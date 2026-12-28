// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

type v56LFSUserOff struct {
	ID          int64              `xorm:"pk autoincr"`
	UserID      int64              `xorm:"UNIQUE NOT NULL"`
	SetBy       int64              `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (v56LFSUserOff) TableName() string { return "slithub_lfs_user_off" }

// v56CreateLFSUserOff creates the table of the per user Git LFS switch (BR-REPO-07-002).
func v56CreateLFSUserOff(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v56LFSUserOff))
}
