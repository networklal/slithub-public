// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/modules/timeutil"
)

func init() {
	db.RegisterModel(new(MergeOverride))
	erasure.RegisterActorColumn("slithub_merge_override", "doer_id")
}

// MergeOverride records one merge past unmet review requirements (BR-CR-04-005, D3). Reasons are comma separated keys.
type MergeOverride struct {
	ID          int64              `xorm:"pk autoincr"`
	IssueID     int64              `xorm:"UNIQUE NOT NULL"`
	RepoID      int64              `xorm:"INDEX NOT NULL"`
	DoerID      int64              `xorm:"NOT NULL"`
	Reasons     string             `xorm:"TEXT NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created NOT NULL"`
}

func (MergeOverride) TableName() string { return "slithub_merge_override" }

// InsertMergeOverride adds the row; the unique index refuses a second row for one change request.
func InsertMergeOverride(ctx context.Context, o *MergeOverride) error {
	_, err := db.GetEngine(ctx).Insert(o)
	return err
}

// GetMergeOverride returns the row of the change request, or nil.
func GetMergeOverride(ctx context.Context, issueID int64) (*MergeOverride, error) {
	o := new(MergeOverride)
	has, err := db.GetEngine(ctx).Where("issue_id = ?", issueID).Get(o)
	if err != nil || !has {
		return nil, err
	}
	return o, nil
}

// DeleteRepoRows removes the rows of every change request of a repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(MergeOverride))
	return err
}
