// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

type v49RepoVisibility struct {
	RepoID      int64              `xorm:"pk"`
	Level       string             `xorm:"VARCHAR(16) NOT NULL"`
	UpdatedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
}

func (v49RepoVisibility) TableName() string { return "slithub_repo_visibility" }

// v49CreateRepoVisibility creates the table of the internal repository level (BR-REPO-01-029).
func v49CreateRepoVisibility(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v49RepoVisibility))
}
