// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// slithubMigration is the log of applied slithub migrations (frozen copy for migration 1).
type slithubMigration struct {
	Version     int64              `xorm:"pk"`
	Description string             `xorm:"VARCHAR(255) NOT NULL"`
	AppliedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (slithubMigration) TableName() string { return "slithub_migration" }

func v1CreateMigrationTable(ctx context.Context, x db.EngineMigration) error {
	return x.Sync(new(slithubMigration))
}
