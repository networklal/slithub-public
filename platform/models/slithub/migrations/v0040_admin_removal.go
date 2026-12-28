// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"

	"xorm.io/xorm"
)

// v40Erasure adds login_hold to slithub_erasure (contract X17f section 3, A-224). Existing rows read empty: unknown.
type v40Erasure struct {
	ID        int64  `xorm:"pk autoincr"`
	LoginHold string `xorm:"VARCHAR(16) NOT NULL DEFAULT ''"`
}

func (v40Erasure) TableName() string { return "slithub_erasure" }

// v40PurgeHold is a frozen copy of models/slithub/erasure.PurgeHold.
type v40PurgeHold struct {
	ID          int64 `xorm:"pk autoincr"`
	UserID      int64 `xorm:"INDEX NOT NULL"`
	ErasureID   int64 `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64 `xorm:"created"`
}

func (v40PurgeHold) TableName() string { return "slithub_purge_hold" }

// v40AddAdminRemoval marks the requests that are over as ended; pending, running and failed ones stay unknown, because
// the old columns cannot tell who holds the sign-in block.
func v40AddAdminRemoval(_ context.Context, x db.EngineMigration) error {
	// v40Erasure names only the new column, so Sync must keep the indexes it does not know
	if _, err := x.SyncWithOptions(xorm.SyncOptions{IgnoreDropIndices: true}, new(v40Erasure), new(v40PurgeHold)); err != nil {
		return err
	}
	_, err := x.Exec("UPDATE slithub_erasure SET login_hold = ? WHERE state IN (?, ?) AND login_hold = ?", "ended", "done", "cancelled", "")
	return err
}
