// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/approval.MergeOverride (contract W18-CR04a D3).
type v44MergeOverride struct {
	ID          int64  `xorm:"pk autoincr"`
	IssueID     int64  `xorm:"UNIQUE NOT NULL"`
	RepoID      int64  `xorm:"INDEX NOT NULL"`
	DoerID      int64  `xorm:"NOT NULL"`
	Reasons     string `xorm:"TEXT NOT NULL"`
	CreatedUnix int64  `xorm:"created NOT NULL"`
}

func (v44MergeOverride) TableName() string { return "slithub_merge_override" }

func v44CreateMergeOverride(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v44MergeOverride))
}
