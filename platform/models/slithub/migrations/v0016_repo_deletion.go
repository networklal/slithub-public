// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v16RepoDeletion is a frozen copy of models/slithub/repodeletion.RepoDeletion (contract S18 section 3; the contract
// names it migration 16, renumbered to the next free number of the base, R4).
type v16RepoDeletion struct {
	RepoID      int64 `xorm:"pk"`
	DeletedBy   int64 `xorm:"NOT NULL INDEX"`
	DeletedUnix int64 `xorm:"NOT NULL"`
	DueUnix     int64 `xorm:"NOT NULL INDEX"`
}

func (v16RepoDeletion) TableName() string { return "slithub_repo_deletion" }

func v16CreateRepoDeletion(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v16RepoDeletion))
}
