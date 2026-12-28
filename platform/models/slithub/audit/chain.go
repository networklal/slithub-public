// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package audit links every audit event into a hash chain in the transaction that writes it.
package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
)

// WriteFailures counts best-effort audit writes that failed (D13).
var WriteFailures = prometheus.NewCounter(prometheus.CounterOpts{
	Name: "slithub_audit_write_failures_total",
	Help: "Audit events that could not be written by best-effort call sites.",
})

func init() {
	prometheus.MustRegister(WriteFailures)
	db.RegisterModel(new(ChainRow))
	db.RegisterModel(new(ChainHead))
	db.RegisterModel(new(Anchor))
	db.RegisterModel(new(Redaction))
}

const SchemaVersion = 1

// VerifyPageSize is the number of chain rows Verify reads at a time.
func VerifyPageSize() int {
	return int(registry.Int(registry.KeyAuditVerifyPageSize, registry.Scope{Kind: registry.ScopeInstance}))
}

// ChainRow links one audit event into the chain.
type ChainRow struct {
	Seq           int64  `xorm:"pk"`
	EventID       int64  `xorm:"UNIQUE NOT NULL"`
	StableID      string `xorm:"VARCHAR(36) UNIQUE NOT NULL"`
	SchemaVersion int    `xorm:"NOT NULL"`
	PrevHash      string `xorm:"VARCHAR(64) NOT NULL"`
	Hash          string `xorm:"VARCHAR(64) NOT NULL"`
}

func (ChainRow) TableName() string { return "slithub_audit_chain" }

// ChainHead is the single row (id 1) naming the newest chain row; its update is the chain lock (D3).
type ChainHead struct {
	ID   int64  `xorm:"pk"`
	Seq  int64  `xorm:"NOT NULL"`
	Hash string `xorm:"VARCHAR(64) NOT NULL"`
}

func (ChainHead) TableName() string { return "slithub_audit_chain_head" }

// Anchor records one prune: verification starts after the newest anchor.
type Anchor struct {
	ID          int64              `xorm:"pk autoincr"`
	Seq         int64              `xorm:"NOT NULL"`
	EventID     int64              `xorm:"NOT NULL"`
	Hash        string             `xorm:"VARCHAR(64) NOT NULL"`
	PrunedCount int64              `xorm:"NOT NULL"`
	CutoffUnix  timeutil.TimeStamp `xorm:"NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (Anchor) TableName() string { return "slithub_audit_anchor" }

// IPEntry is the D4 ip_address entry: HMAC-SHA256 of the IP under a key derived from SECRET_KEY, lowercase hex.
// The raw IP is never hashed, because readers see the link hash and an IPv4 address is cheap to brute-force.
func IPEntry(ip string) string {
	k := hmac.New(sha256.New, []byte(setting.SecretKey))
	_, _ = k.Write([]byte("slithub.audit.ip_address"))
	m := hmac.New(sha256.New, k.Sum(nil))
	_, _ = m.Write([]byte(ip))
	return hex.EncodeToString(m.Sum(nil))
}

// Hash is the D4 link hash: length-prefixed entries, SHA-256, lowercase hex.
func Hash(prev string, seq int64, stableID string, schemaVersion int, e *audit_model.Event) string {
	i := func(v int64) string { return strconv.FormatInt(v, 10) }
	h := sha256.New()
	for _, v := range []string{
		prev, i(seq), stableID, strconv.Itoa(schemaVersion),
		i(e.ID), string(e.Action), i(e.ActorID), e.ActorName, e.ActorCredential, i(e.ImpersonatorID), e.ImpersonatorName,
		string(e.ScopeType), i(e.ScopeID), e.ScopeName, string(e.Origin), e.Message, e.Metadata, IPEntry(e.IPAddress), i(int64(e.TimestampUnix)),
	} {
		_, _ = fmt.Fprintf(h, "%d:%s\n", len(v), v)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func lockHead(ctx context.Context) error {
	_, err := db.GetEngine(ctx).Exec("UPDATE slithub_audit_chain_head SET seq = seq WHERE id = 1")
	return err
}

func getHead(ctx context.Context) (*ChainHead, error) {
	head := &ChainHead{ID: 1}
	if _, err := db.GetEngine(ctx).ID(1).Get(head); err != nil {
		return nil, err
	}
	return head, nil
}

// InsertChained inserts the event and its chain row in one transaction (joining the caller's).
func InsertChained(ctx context.Context, e *audit_model.Event) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		res, err := db.GetEngine(ctx).Exec("UPDATE slithub_audit_chain_head SET seq = seq + 1 WHERE id = 1")
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return errors.New("audit chain head row 1 is missing (slithub migration 2 creates it)")
		}
		head, err := getHead(ctx)
		if err != nil {
			return err
		}
		if err := db.Insert(ctx, e); err != nil {
			return err
		}
		row := &ChainRow{Seq: head.Seq, EventID: e.ID, StableID: uuid.NewString(), SchemaVersion: SchemaVersion, PrevHash: head.Hash}
		row.Hash = Hash(row.PrevHash, row.Seq, row.StableID, row.SchemaVersion, e)
		if err := db.Insert(ctx, row); err != nil {
			return err
		}
		_, err = db.GetEngine(ctx).Exec("UPDATE slithub_audit_chain_head SET hash = ? WHERE id = 1", row.Hash)
		return err
	})
}

// PruneBefore deletes the chained events up to the highest seq older than cutoff (D7) and leaves an anchor.
// A nil anchor means nothing was pruned.
func PruneBefore(ctx context.Context, cutoff timeutil.TimeStamp) (*Anchor, error) {
	return db.WithTx2(ctx, func(ctx context.Context) (*Anchor, error) {
		if err := lockHead(ctx); err != nil {
			return nil, err
		}
		last := &ChainRow{}
		has, err := db.GetEngine(ctx).Table("slithub_audit_chain").Select("slithub_audit_chain.*").
			Join("INNER", "audit_event", "audit_event.id = slithub_audit_chain.event_id").
			Where("audit_event.timestamp_unix < ?", cutoff).Desc("slithub_audit_chain.seq").Get(last)
		if err != nil || !has {
			return nil, err
		}
		res, err := db.GetEngine(ctx).Exec("DELETE FROM audit_event WHERE id IN (SELECT event_id FROM slithub_audit_chain WHERE seq <= ?)", last.Seq)
		if err != nil {
			return nil, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return nil, err
		}
		if _, err := db.GetEngine(ctx).Exec("DELETE FROM slithub_audit_redaction WHERE event_id IN (SELECT event_id FROM slithub_audit_chain WHERE seq <= ?)", last.Seq); err != nil {
			return nil, err
		}
		if _, err := db.GetEngine(ctx).Exec("DELETE FROM slithub_audit_chain WHERE seq <= ?", last.Seq); err != nil {
			return nil, err
		}
		if _, err := db.GetEngine(ctx).Exec("DELETE FROM slithub_audit_drop WHERE seq <= ?", last.Seq); err != nil {
			return nil, err
		}
		a := &Anchor{Seq: last.Seq, EventID: last.EventID, Hash: last.Hash, PrunedCount: n, CutoffUnix: cutoff, CreatedUnix: timeutil.TimeStampNow()}
		return a, db.Insert(ctx, a)
	})
}

// Break is the first broken link Verify found.
type Break struct {
	Seq, EventID int64
	Reason       string
}

type Report struct {
	OK              bool
	Checked         int64
	FirstSeq        int64
	LastSeq         int64
	Anchor          *Anchor
	FirstBroken     *Break
	UnchainedEvents int64
	Redacted        int64
}

// Verify walks the chain from the newest anchor to the head and reports the first broken link.
// On PostgreSQL it reads one snapshot, so audit writes go on; other engines hold the head lock while it reads.
func Verify(ctx context.Context) (*Report, error) {
	if setting.Database.Type.IsPostgreSQL() {
		// outside production the first reused session of a process runs a SELECT 1 inside GetEngine, and SET TRANSACTION
		// must precede every query: spend it on an empty transaction
		if err := db.WithTx(ctx, func(ctx context.Context) error { db.GetEngine(ctx); return nil }); err != nil {
			return nil, err
		}
	}
	return db.WithTx2(ctx, func(ctx context.Context) (*Report, error) {
		if setting.Database.Type.IsPostgreSQL() {
			// Verify never runs inside a caller's transaction, so this is the first statement of its own
			if _, err := db.GetEngine(ctx).Exec("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"); err != nil {
				return nil, err
			}
		} else if err := lockHead(ctx); err != nil {
			return nil, err
		}
		head, err := getHead(ctx)
		if err != nil {
			return nil, err
		}
		r := &Report{}
		expected, prev := int64(1), ""
		anchor := &Anchor{}
		if has, err := db.GetEngine(ctx).Desc("id").Get(anchor); err != nil {
			return nil, err
		} else if has {
			r.Anchor = anchor
			expected, prev = anchor.Seq+1, anchor.Hash
		}

	pages:
		for {
			var rows []*ChainRow
			if err := db.GetEngine(ctx).Where("seq >= ? AND seq <= ?", expected, head.Seq).Asc("seq").Limit(VerifyPageSize()).Find(&rows); err != nil {
				return nil, err
			}
			if len(rows) == 0 {
				break
			}
			ids := make([]int64, len(rows))
			for i, row := range rows {
				ids[i] = row.EventID
			}
			events := map[int64]*audit_model.Event{}
			if err := db.GetEngine(ctx).In("id", ids).Find(&events); err != nil {
				return nil, err
			}
			dropped, err := DropsFor(ctx, ids) // S40: Git events deleted by their shorter retention
			if err != nil {
				return nil, err
			}
			for _, row := range rows {
				if r.FirstSeq == 0 {
					r.FirstSeq = row.Seq
				}
				r.LastSeq = row.Seq
				r.Checked++
				reason := ""
				e := events[row.EventID]
				switch {
				case row.Seq != expected:
					reason = "seq_gap"
				case e == nil:
					// S40, X15-27: a missing event passes only for a Git drop row of this seq with an intact link
					d := dropped[row.EventID]
					switch {
					case d == nil || d.Seq != row.Seq || !slices.Contains(GitDropActions, d.Action):
						reason = "event_missing"
					case row.PrevHash != prev:
						reason = "prev_hash_mismatch"
					}
				case row.PrevHash != prev:
					reason = "prev_hash_mismatch"
				case Hash(row.PrevHash, row.Seq, row.StableID, row.SchemaVersion, e) != row.Hash:
					reason = "hash_mismatch"
					if ok, err := redactedMatches(ctx, row, e); err != nil {
						return nil, err
					} else if ok {
						reason = ""
						r.Redacted++
					}
				}
				if reason != "" {
					r.FirstBroken = &Break{Seq: row.Seq, EventID: row.EventID, Reason: reason}
					break pages
				}
				expected, prev = row.Seq+1, row.Hash
			}
		}
		if r.FirstBroken == nil && (head.Seq != expected-1 || head.Hash != prev) {
			r.FirstBroken = &Break{Seq: head.Seq, Reason: "head_mismatch"}
		}

		if r.FirstBroken == nil {
			if r.FirstBroken, err = verifyRedactions(ctx); err != nil {
				return nil, err
			}
		}

		if r.UnchainedEvents, err = db.GetEngine(ctx).Where("NOT EXISTS (SELECT 1 FROM slithub_audit_chain c WHERE c.event_id = audit_event.id)").Count(new(audit_model.Event)); err != nil {
			return nil, err
		}
		r.OK = r.FirstBroken == nil && r.UnchainedEvents == 0
		return r, nil
	})
}

// ChainRows returns the chain rows of the given events, keyed by event ID.
func ChainRows(ctx context.Context, eventIDs []int64) (map[int64]*ChainRow, error) {
	rows := make(map[int64]*ChainRow, len(eventIDs))
	if len(eventIDs) == 0 {
		return rows, nil
	}
	var list []*ChainRow
	if err := db.GetEngine(ctx).In("event_id", eventIDs).Find(&list); err != nil {
		return nil, err
	}
	for _, row := range list {
		rows[row.EventID] = row
	}
	return rows, nil
}

// HeadSeq returns the seq of the newest chain row (head row 1); an audit stream starts there (C4 D8).
func HeadSeq(ctx context.Context) (int64, error) {
	head, err := getHead(ctx)
	if err != nil {
		return 0, err
	}
	return head.Seq, nil
}

// ChainRowsAfter returns up to limit chain rows with seq > afterSeq, ascending (C4 handler step 2).
func ChainRowsAfter(ctx context.Context, afterSeq int64, limit int) ([]*ChainRow, error) {
	var rows []*ChainRow
	return rows, db.GetEngine(ctx).Where("seq > ?", afterSeq).Asc("seq").Limit(limit).Find(&rows)
}
