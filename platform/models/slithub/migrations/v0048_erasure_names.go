// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"

	"xorm.io/xorm"
)

// v48Erasure adds names to slithub_erasure (contract X20b finding 23). Existing rows read empty.
type v48Erasure struct {
	ID    int64  `xorm:"pk autoincr"`
	Names string `xorm:"TEXT"`
}

func (v48Erasure) TableName() string { return "slithub_erasure" }

func v48AddErasureNames(_ context.Context, x db.EngineMigration) error {
	// v48Erasure names only the new column, so Sync must keep the indexes it does not know
	_, err := x.SyncWithOptions(xorm.SyncOptions{IgnoreDropIndices: true}, new(v48Erasure))
	return err
}
