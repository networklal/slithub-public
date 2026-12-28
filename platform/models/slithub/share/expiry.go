// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package share

import (
	"context"
	"time"

	"gitea.dev/models/db"
)

// AccessExpiry ends a team membership (team kind) or a repository role (repo kind) of a user at ExpiresUnix.
type AccessExpiry struct {
	ID           int64  `xorm:"pk autoincr"`
	Kind         string `xorm:"VARCHAR(8) NOT NULL UNIQUE(k)"`
	TargetID     int64  `xorm:"NOT NULL UNIQUE(k)"`
	UserID       int64  `xorm:"NOT NULL UNIQUE(k) INDEX(u)"`
	ExpiresUnix  int64  `xorm:"NOT NULL INDEX(e)"`
	NotifiedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedBy    int64
	CreatedUnix  int64
}

// TableName is the slithub table.
func (AccessExpiry) TableName() string { return "slithub_access_expiry" }

// SetExpiry writes or replaces the expiry of user on a target; expires 0 removes it.
func SetExpiry(ctx context.Context, kind string, targetID, userID, expires, createdBy int64) error {
	e := db.GetEngine(ctx)
	if _, err := e.Where("kind = ? AND target_id = ? AND user_id = ?", kind, targetID, userID).Delete(new(AccessExpiry)); err != nil {
		return err
	}
	if expires <= 0 {
		return nil
	}
	return db.Insert(ctx, &AccessExpiry{Kind: kind, TargetID: targetID, UserID: userID, ExpiresUnix: expires, CreatedBy: createdBy, CreatedUnix: time.Now().Unix()})
}

// ListExpiries lists the expiries of one target.
func ListExpiries(ctx context.Context, kind string, targetID int64) ([]*AccessExpiry, error) {
	rows := make([]*AccessExpiry, 0)
	return rows, db.GetEngine(ctx).Where("kind = ? AND target_id = ?", kind, targetID).OrderBy("expires_unix").Find(&rows)
}

// AllExpiries lists every expiry row, soonest first.
func AllExpiries(ctx context.Context) ([]*AccessExpiry, error) {
	rows := make([]*AccessExpiry, 0)
	return rows, db.GetEngine(ctx).OrderBy("expires_unix").Find(&rows)
}

// DeleteExpiry removes one expiry row.
func DeleteExpiry(ctx context.Context, id int64) error {
	_, err := db.GetEngine(ctx).ID(id).Delete(new(AccessExpiry))
	return err
}

// MarkNotified stores the time of the expiry notice.
func MarkNotified(ctx context.Context, id, at int64) error {
	_, err := db.GetEngine(ctx).ID(id).Cols("notified_unix").Update(&AccessExpiry{NotifiedUnix: at})
	return err
}
