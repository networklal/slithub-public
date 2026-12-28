// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/mergequeue (contract W18-CR05a D1).
type v57MergeQueueBranch struct {
	ID          int64  `xorm:"pk autoincr"`
	RepoID      int64  `xorm:"UNIQUE(repo_branch) INDEX NOT NULL"`
	BranchName  string `xorm:"VARCHAR(255) UNIQUE(repo_branch) NOT NULL"`
	CreatedUnix int64  `xorm:"created"`
}

func (v57MergeQueueBranch) TableName() string { return "slithub_merge_queue_branch" }

type v57MergeQueueEntry struct {
	ID            int64  `xorm:"pk autoincr"`
	RepoID        int64  `xorm:"INDEX(repo_base) NOT NULL"`
	BaseBranch    string `xorm:"VARCHAR(255) INDEX(repo_base) NOT NULL"`
	PullID        int64  `xorm:"INDEX NOT NULL"`
	Position      int    `xorm:"INT NOT NULL DEFAULT 0"`
	DoerID        int64  `xorm:"NOT NULL"`
	HeadCommitID  string `xorm:"VARCHAR(64) NOT NULL"`
	QueueBranch   string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	QueueCommitID string `xorm:"VARCHAR(64) INDEX NOT NULL DEFAULT ''"`
	BaseTreeID    string `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	State         string `xorm:"VARCHAR(10) NOT NULL"`
	Reason        string `xorm:"TEXT"`
	CreatedUnix   int64  `xorm:"created"`
	UpdatedUnix   int64  `xorm:"updated"`
}

func (v57MergeQueueEntry) TableName() string { return "slithub_merge_queue_entry" }

func v57CreateMergeQueue(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v57MergeQueueBranch), new(v57MergeQueueEntry))
}
