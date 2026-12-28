// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/repoindex.RepoReadme (contract W18-SEARCH01a D5).
type v62RepoReadme struct {
	RepoID      int64  `xorm:"pk"`
	CommitID    string `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	Content     string `xorm:"LONGTEXT"`
	UpdatedUnix int64  `xorm:"INDEX updated"`
}

func (v62RepoReadme) TableName() string { return "slithub_repo_readme" }

func v62CreateRepoReadme(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v62RepoReadme))
}
