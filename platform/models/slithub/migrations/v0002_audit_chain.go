// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"

	"gitea.dev/models/db"
	"gitea.dev/modules/setting"

	"github.com/google/uuid"
)

// Frozen copies for migration 2 (F2 contract section 3).
type v2ChainRow struct {
	Seq           int64  `xorm:"pk"`
	EventID       int64  `xorm:"UNIQUE NOT NULL"`
	StableID      string `xorm:"VARCHAR(36) UNIQUE NOT NULL"`
	SchemaVersion int    `xorm:"NOT NULL"`
	PrevHash      string `xorm:"VARCHAR(64) NOT NULL"`
	Hash          string `xorm:"VARCHAR(64) NOT NULL"`
}

func (v2ChainRow) TableName() string { return "slithub_audit_chain" }

type v2ChainHead struct {
	ID   int64  `xorm:"pk"`
	Seq  int64  `xorm:"NOT NULL"`
	Hash string `xorm:"VARCHAR(64) NOT NULL"`
}

func (v2ChainHead) TableName() string { return "slithub_audit_chain_head" }

type v2Anchor struct {
	ID          int64  `xorm:"pk autoincr"`
	Seq         int64  `xorm:"NOT NULL"`
	EventID     int64  `xorm:"NOT NULL"`
	Hash        string `xorm:"VARCHAR(64) NOT NULL"`
	PrunedCount int64  `xorm:"NOT NULL"`
	CutoffUnix  int64  `xorm:"NOT NULL"`
	CreatedUnix int64  `xorm:"NOT NULL"`
}

func (v2Anchor) TableName() string { return "slithub_audit_anchor" }

// v2Event holds the audit_event columns the hash covers.
type v2Event struct {
	ID               int64 `xorm:"pk autoincr"`
	Action           string
	ActorID          int64
	ActorName        string
	ActorCredential  string
	ImpersonatorID   int64
	ImpersonatorName string
	ScopeType        string
	ScopeID          int64
	ScopeName        string
	Origin           string
	Message          string
	Metadata         string `xorm:"LONGTEXT JSON"`
	IPAddress        string
	TimestampUnix    int64
}

func (v2Event) TableName() string { return "audit_event" }

// v2IPEntry is the frozen D4 ip_address entry: HMAC-SHA256 of the IP under a key derived from SECRET_KEY.
func v2IPEntry(ip string) string {
	k := hmac.New(sha256.New, []byte(setting.SecretKey))
	_, _ = k.Write([]byte("slithub.audit.ip_address"))
	m := hmac.New(sha256.New, k.Sum(nil))
	_, _ = m.Write([]byte(ip))
	return hex.EncodeToString(m.Sum(nil))
}

func v2Hash(prev string, seq int64, stableID string, schemaVersion int, e *v2Event) string {
	i := func(v int64) string { return strconv.FormatInt(v, 10) }
	h := sha256.New()
	for _, v := range []string{
		prev, i(seq), stableID, strconv.Itoa(schemaVersion),
		i(e.ID), e.Action, i(e.ActorID), e.ActorName, e.ActorCredential, i(e.ImpersonatorID), e.ImpersonatorName,
		e.ScopeType, i(e.ScopeID), e.ScopeName, e.Origin, e.Message, e.Metadata, v2IPEntry(e.IPAddress), i(e.TimestampUnix),
	} {
		_, _ = fmt.Fprintf(h, "%d:%s\n", len(v), v)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func v2CreateAuditChain(ctx context.Context, x db.EngineMigration) error {
	if err := x.Sync(new(v2ChainRow), new(v2ChainHead), new(v2Anchor)); err != nil {
		return err
	}
	if has, err := x.Exist(&v2ChainHead{ID: 1}); err != nil {
		return err
	} else if !has {
		if _, err := x.Insert(&v2ChainHead{ID: 1}); err != nil {
			return err
		}
	}
	if exists, err := x.IsTableExist("audit_event"); err != nil || !exists {
		return err
	}

	// shortcut: all IDs in memory, 8 bytes each; page them if a database ever holds tens of millions of events.
	var ids []int64
	if err := x.SQL("SELECT id FROM audit_event WHERE id NOT IN (SELECT event_id FROM slithub_audit_chain) ORDER BY id").Find(&ids); err != nil {
		return err
	}
	for _, id := range ids {
		if err := v2ChainOne(x, id); err != nil {
			return fmt.Errorf("chain event %d: %w", id, err)
		}
	}
	return nil
}

func v2ChainOne(x db.EngineMigration, id int64) error {
	sess := x.NewSession()
	defer sess.Close()
	if err := sess.Begin(); err != nil {
		return err
	}
	e, head := &v2Event{}, &v2ChainHead{}
	if _, err := sess.ID(id).Get(e); err != nil {
		return err
	}
	if _, err := sess.ID(1).Get(head); err != nil {
		return err
	}
	row := &v2ChainRow{Seq: head.Seq + 1, EventID: id, StableID: uuid.NewString(), SchemaVersion: 1, PrevHash: head.Hash}
	row.Hash = v2Hash(row.PrevHash, row.Seq, row.StableID, row.SchemaVersion, e)
	if _, err := sess.Insert(row); err != nil {
		return err
	}
	if _, err := sess.Exec("UPDATE slithub_audit_chain_head SET seq = ?, hash = ? WHERE id = 1", row.Seq, row.Hash); err != nil {
		return err
	}
	return sess.Commit()
}
