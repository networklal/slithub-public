// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/rebasenote.Note (contract W18-CR05b D9).
type v51RebaseNote struct {
	ID          int64  `xorm:"pk autoincr"`
	IssueID     int64  `xorm:"INDEX NOT NULL"`
	RepoID      int64  `xorm:"INDEX NOT NULL"`
	CommitID    string `xorm:"VARCHAR(64) NOT NULL"`
	BaseBranch  string `xorm:"VARCHAR(255) NOT NULL"`
	CreatedUnix int64  `xorm:"created"`
}

func (v51RebaseNote) TableName() string { return "slithub_rebase_note" }

func v51CreateRebaseNote(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v51RebaseNote))
}
