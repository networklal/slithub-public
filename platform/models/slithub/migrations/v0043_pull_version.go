// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/pullversion.Version (contract W18-CR02b section 4.1).
type v43PullVersion struct {
	ID           int64  `xorm:"pk autoincr"`
	RepoID       int64  `xorm:"INDEX NOT NULL"`
	PullID       int64  `xorm:"UNIQUE(pull_version) INDEX(pull_head) NOT NULL"`
	Version      int    `xorm:"UNIQUE(pull_version) NOT NULL"`
	HeadSHA      string `xorm:"VARCHAR(64) INDEX(pull_head) NOT NULL"`
	MergeBaseSHA string `xorm:"VARCHAR(64) NOT NULL"`
	PusherID     int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix  int64  `xorm:"created NOT NULL"`
}

func (v43PullVersion) TableName() string { return "slithub_pull_version" }

func v43CreatePullVersion(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v43PullVersion))
}
