// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"
)

// Redaction is one row of slithub_audit_redaction: the hash of an event as an erasure changed it,
// linked per request so that a forged or removed row breaks the link chain (C2 4.3, SEC-E2).
type Redaction struct {
	ErasureID    int64  `xorm:"pk"`
	Seq          int64  `xorm:"pk"`
	EventID      int64  `xorm:"INDEX NOT NULL"`
	RedactedHash string `xorm:"VARCHAR(64) NOT NULL"`
	PrevLink     string `xorm:"VARCHAR(64) NOT NULL"`
	Link         string `xorm:"VARCHAR(64) NOT NULL"`
}

func (Redaction) TableName() string { return "slithub_audit_redaction" }

// RedactionLink is the SHA-256 of the D4 entry encoding of prev_link, seq, event_id and redacted_hash.
func RedactionLink(prev string, seq, eventID int64, redactedHash string) string {
	h := sha256.New()
	for _, v := range []string{prev, strconv.FormatInt(seq, 10), strconv.FormatInt(eventID, 10), redactedHash} {
		_, _ = fmt.Fprintf(h, "%d:%s\n", len(v), v)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ErrRedactSubject refuses a redaction without a real user (system users and imported subjects).
var ErrRedactSubject = errors.New("rule subject: redaction needs a user ID above 0")

// Redact rewrites the chained events that change modifies, one transaction per batch of erasure.redact_batch_size
// events, each holding the head lock, and appends a redaction row per changed event. It runs outside any
// transaction; batches already committed stay when it fails. It returns the count and the last link.
func Redact(ctx context.Context, erasureID, subjectID int64, change func(e *audit_model.Event) bool) (n int64, digest string, err error) {
	if subjectID <= 0 {
		return 0, "", ErrRedactSubject
	}
	lastSeq := int64(0)
	for {
		done := false
		err = db.WithTx(ctx, func(ctx context.Context) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := lockHead(ctx); err != nil {
				return err
			}
			batch := int(registry.Int(registry.KeyErasureRedactBatchSize, registry.Scope{Kind: registry.ScopeInstance}))
			var rows []*ChainRow
			if err := db.GetEngine(ctx).Where("seq > ?", lastSeq).Asc("seq").Limit(batch).Find(&rows); err != nil {
				return err
			}
			if len(rows) == 0 {
				done = true
				return nil
			}
			ids := make([]int64, len(rows))
			for i, row := range rows {
				ids[i] = row.EventID
			}
			events := map[int64]*audit_model.Event{}
			if err := db.GetEngine(ctx).In("id", ids).Find(&events); err != nil {
				return err
			}
			bn, bdigest := n, digest
			for _, row := range rows {
				if err := ctx.Err(); err != nil {
					return err
				}
				e := events[row.EventID]
				if e == nil || !change(e) {
					continue
				}
				if _, err := db.GetEngine(ctx).ID(e.ID).AllCols().NoAutoCondition().Update(e); err != nil {
					return err
				}
				bn++
				rh := Hash(row.PrevHash, row.Seq, row.StableID, row.SchemaVersion, e)
				red := &Redaction{ErasureID: erasureID, Seq: bn, EventID: e.ID, RedactedHash: rh, PrevLink: bdigest, Link: RedactionLink(bdigest, bn, e.ID, rh)}
				if err := db.Insert(ctx, red); err != nil {
					return err
				}
				bdigest = red.Link
			}
			n, digest = bn, bdigest
			lastSeq = rows[len(rows)-1].Seq
			done = len(rows) < batch
			return nil
		})
		if err != nil || done {
			return n, digest, err
		}
	}
}

// RedactionDigest returns the count and last link of a request's redaction rows.
func RedactionDigest(ctx context.Context, erasureID int64) (int64, string, error) {
	last := &Redaction{}
	has, err := db.GetEngine(ctx).Where("erasure_id = ?", erasureID).Desc("seq").Get(last)
	if err != nil || !has {
		return 0, "", err
	}
	n, err := db.GetEngine(ctx).Where("erasure_id = ?", erasureID).Count(new(Redaction))
	return n, last.Link, err
}

// redactedMatches reports whether the event, which no longer matches its chain hash, matches its newest redaction row.
func redactedMatches(ctx context.Context, row *ChainRow, e *audit_model.Event) (bool, error) {
	red := &Redaction{}
	has, err := db.GetEngine(ctx).Where("event_id = ?", row.EventID).Desc("erasure_id").Get(red)
	if err != nil || !has {
		return false, err
	}
	return Hash(row.PrevHash, row.Seq, row.StableID, row.SchemaVersion, e) == red.RedactedHash, nil
}

type erasureEnd struct {
	ID         int64
	EndEventID int64
	State      string `xorm:"state"`
}

// verifyRedactions checks each request's redaction link chain and, when its final event still exists,
// that the event names the request and holds the last link (C2 4.3).
func verifyRedactions(ctx context.Context) (*Break, error) {
	var reqIDs []int64
	if err := db.GetEngine(ctx).Table("slithub_audit_redaction").Distinct("erasure_id").Asc("erasure_id").Find(&reqIDs); err != nil {
		return nil, err
	}
	for _, id := range reqIDs {
		var rows []*Redaction
		if err := db.GetEngine(ctx).Where("erasure_id = ?", id).Asc("seq").Find(&rows); err != nil {
			return nil, err
		}
		prev := ""
		for i, row := range rows {
			if (i > 0 && row.PrevLink != prev) || RedactionLink(row.PrevLink, row.Seq, row.EventID, row.RedactedHash) != row.Link {
				return &Break{EventID: row.EventID, Reason: "redaction_mismatch"}, nil
			}
			prev = row.Link
		}
		end := &erasureEnd{}
		has, err := db.GetEngine(ctx).Table("slithub_erasure").Cols("id", "end_event_id", "state").Where("id = ?", id).Get(end)
		if err != nil {
			return nil, err
		}
		if !has { // X4-13: redaction rows without their request
			return &Break{EventID: rows[0].EventID, Reason: "redaction_mismatch"}, nil
		}
		if end.EndEventID <= 0 {
			if end.State == erasure_model.StateRunning {
				continue // killed between batches: inner links only until the recovery records erasure_fail
			}
			return &Break{EventID: rows[len(rows)-1].EventID, Reason: "redaction_mismatch"}, nil
		}
		ev := &audit_model.Event{}
		if has, err := db.GetEngine(ctx).ID(end.EndEventID).Get(ev); err != nil {
			return nil, err
		} else if !has {
			continue // pruned
		}
		var md struct {
			After struct {
				ErasureID       int64  `json:"erasure_id"`
				RedactionDigest string `json:"redaction_digest"`
			} `json:"after"`
		}
		_ = json.Unmarshal([]byte(ev.Metadata), &md)
		if (ev.Action != "erasure_complete" && ev.Action != "erasure_fail") || md.After.ErasureID != id || md.After.RedactionDigest != prev {
			return &Break{EventID: ev.ID, Reason: "redaction_mismatch"}, nil
		}
	}
	return nil, nil
}
