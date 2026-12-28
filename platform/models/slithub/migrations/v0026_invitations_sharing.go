// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/share (contract S31 section 3).
type v26Invitation struct {
	ID                int64   `xorm:"pk autoincr"`
	Kind              string  `xorm:"VARCHAR(8) NOT NULL"`
	TeamInviteID      int64   `xorm:"INDEX"`
	TeamID            int64   `xorm:"NOT NULL DEFAULT 0"`
	RepoID            int64   `xorm:"NOT NULL DEFAULT 0"`
	OrgID             int64   `xorm:"INDEX NOT NULL DEFAULT 0"`
	Email             string  `xorm:"VARCHAR(255) NOT NULL"`
	Role              string  `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	RoleID            int64   `xorm:"NOT NULL DEFAULT 0"`
	TokenHash         *string `xorm:"VARCHAR(64) NULL INDEX"`
	AccessExpiresUnix int64   `xorm:"NOT NULL DEFAULT 0"`
	InviterID         int64   `xorm:"NOT NULL DEFAULT 0"`
	RemindersSent     int     `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix       int64   `xorm:"INDEX NOT NULL DEFAULT 0"`
}

func (v26Invitation) TableName() string { return "slithub_invitation" }

type v26AccessExpiry struct {
	ID           int64  `xorm:"pk autoincr"`
	Kind         string `xorm:"VARCHAR(8) NOT NULL UNIQUE(k)"`
	TargetID     int64  `xorm:"NOT NULL UNIQUE(k)"`
	UserID       int64  `xorm:"NOT NULL UNIQUE(k) INDEX(u)"`
	ExpiresUnix  int64  `xorm:"NOT NULL INDEX(e)"`
	NotifiedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedBy    int64
	CreatedUnix  int64
}

func (v26AccessExpiry) TableName() string { return "slithub_access_expiry" }

type v26Share struct {
	ID          int64  `xorm:"pk autoincr"`
	Kind        string `xorm:"VARCHAR(8) NOT NULL UNIQUE(s)"`
	TargetID    int64  `xorm:"NOT NULL UNIQUE(s)"`
	GroupID     int64  `xorm:"NOT NULL UNIQUE(s) INDEX(g)"`
	MaxRole     string `xorm:"VARCHAR(64) NOT NULL"`
	ExpiresUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedBy   int64
	CreatedUnix int64
}

func (v26Share) TableName() string { return "slithub_share" }

type v26SharePolicy struct {
	OrgID          int64 `xorm:"pk"`
	PreventSharing bool  `xorm:"NOT NULL DEFAULT false"`
	UpdatedBy      int64
	UpdatedUnix    int64
}

func (v26SharePolicy) TableName() string { return "slithub_share_policy" }

func v26CreateInvitationsSharing(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v26Invitation), new(v26AccessExpiry), new(v26Share), new(v26SharePolicy))
}
