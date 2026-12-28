// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// sessionV66 is a frozen copy of models/slithub/signin.Session with the passkey mark (BR-IAM-01-001). The full copy
// keeps the indexes.
type sessionV66 struct {
	ID              int64              `xorm:"pk autoincr"`
	UserID          int64              `xorm:"INDEX NOT NULL"`
	RememberTokenID string             `xorm:"TEXT NOT NULL DEFAULT ''"`
	IP              string             `xorm:"TEXT"`
	UserAgent       string             `xorm:"TEXT"`
	CreatedUnix     timeutil.TimeStamp `xorm:"created INDEX"`
	LastSeenUnix    timeutil.TimeStamp `xorm:"INDEX"`
	SignedInUnix    timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
	Passkey         bool               `xorm:"NOT NULL DEFAULT false"`
}

func (sessionV66) TableName() string { return "slithub_session" }

func v66SessionPasskey(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(sessionV66))
}
