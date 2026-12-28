// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package obs

import (
	"context"
	"time"

	"gitea.dev/models/db"
)

// Cursor names.
const (
	CursorAuditStream = "audit_stream" // last exported chain seq (C5 D11)
	CursorHeartbeat   = "heartbeat"    // Unix time of the last good evaluation (C5 D27)
)

// Cursor is one row of slithub_obs_cursor.
type Cursor struct {
	Name        string `xorm:"pk VARCHAR(64)"`
	Seq         int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (Cursor) TableName() string { return "slithub_obs_cursor" }

// GetCursor returns the seq of a cursor and whether the row exists.
func GetCursor(ctx context.Context, name string) (int64, bool, error) {
	c := &Cursor{}
	has, err := db.GetEngine(ctx).ID(name).Get(c)
	return c.Seq, has, err
}

// SetCursor stores the seq of a cursor, creating the row when missing.
func SetCursor(ctx context.Context, name string, seq int64) error {
	c := &Cursor{Name: name, Seq: seq, UpdatedUnix: time.Now().Unix()}
	n, err := db.GetEngine(ctx).ID(name).Cols("seq", "updated_unix").Update(c)
	if err != nil || n > 0 {
		return err
	}
	if _, has, err := GetCursor(ctx, name); err != nil || has {
		return err // the row exists with the same values
	}
	return db.Insert(ctx, c)
}
