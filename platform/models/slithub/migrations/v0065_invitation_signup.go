// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/share.Invitation: v26Invitation plus signup (contract W19-IAM02). The whole struct keeps
// the indexes.
type v65Invitation struct {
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
	Signup            int     `xorm:"NOT NULL DEFAULT 0"`
}

func (v65Invitation) TableName() string { return "slithub_invitation" }

func v65InvitationSignup(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v65Invitation))
}
