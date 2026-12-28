// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// sessionV11 is a frozen copy of models/slithub/signin.Session with the original sign-in time (X4-44).
type sessionV11 struct {
	ID              int64              `xorm:"pk autoincr"`
	UserID          int64              `xorm:"INDEX NOT NULL"`
	RememberTokenID string             `xorm:"TEXT NOT NULL DEFAULT ''"`
	IP              string             `xorm:"TEXT"`
	UserAgent       string             `xorm:"TEXT"`
	CreatedUnix     timeutil.TimeStamp `xorm:"created INDEX"`
	LastSeenUnix    timeutil.TimeStamp `xorm:"INDEX"`
	SignedInUnix    timeutil.TimeStamp `xorm:"NOT NULL DEFAULT 0"`
}

func (sessionV11) TableName() string { return "slithub_session" }

func v11SessionSignedIn(_ context.Context, x db.EngineMigration) error {
	if err := x.Sync(new(sessionV11)); err != nil {
		return err
	}
	_, err := x.Exec("UPDATE slithub_session SET signed_in_unix = created_unix WHERE signed_in_unix = 0")
	return err
}
