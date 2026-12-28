// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package scanfinding stores the code scanner findings imported for commits (contract W18-CR02c, BR-CR-02-019).
package scanfinding

import (
	"context"
	"slices"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
)

func init() {
	db.RegisterModel(new(Finding))
}

// Finding is one result of a scanner for one commit; StartLine and EndLine 0 mean the whole file.
type Finding struct {
	ID          int64              `xorm:"pk autoincr"`
	RepoID      int64              `xorm:"INDEX(repo_commit) NOT NULL"`
	CommitSHA   string             `xorm:"VARCHAR(64) INDEX(repo_commit) NOT NULL"`
	Tool        string             `xorm:"VARCHAR(255) NOT NULL"`
	RuleID      string             `xorm:"VARCHAR(255) NOT NULL"`
	Level       string             `xorm:"VARCHAR(10) NOT NULL"` // error, warning or note
	Path        string             `xorm:"TEXT NOT NULL"`
	StartLine   int                `xorm:"INT NOT NULL"`
	EndLine     int                `xorm:"INT NOT NULL"`
	Message     string             `xorm:"TEXT NOT NULL"`
	Description string             `xorm:"TEXT NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created NOT NULL"`
}

func (Finding) TableName() string { return "slithub_scan_finding" }

func atCommit(ctx context.Context, repoID int64, sha string) db.Session {
	return db.GetEngine(ctx).Where("repo_id = ? AND commit_sha = ?", repoID, sha)
}

// CountByTool returns the number of stored findings of a commit per tool.
func CountByTool(ctx context.Context, repoID int64, sha string) (map[string]int64, error) {
	var rows []struct {
		Tool string
		Num  int64
	}
	if err := atCommit(ctx, repoID, sha).Table(new(Finding)).Select("tool, COUNT(*) AS num").GroupBy("tool").Find(&rows); err != nil {
		return nil, err
	}
	res := make(map[string]int64, len(rows))
	for _, r := range rows {
		res[r.Tool] = r.Num
	}
	return res, nil
}

// DeleteTools removes the findings of the named tools for a commit.
func DeleteTools(ctx context.Context, repoID int64, sha string, tools []string) error {
	if len(tools) == 0 {
		return nil
	}
	_, err := atCommit(ctx, repoID, sha).In("tool", tools).Delete(new(Finding))
	return err
}

// Insert stores the findings in their order; call it inside a transaction.
func Insert(ctx context.Context, list []*Finding) error {
	for batch := range slices.Chunk(list, db.MaxBatchInsertSize(new(Finding))) {
		if _, err := db.GetEngine(ctx).Insert(&batch); err != nil {
			return err
		}
	}
	return nil
}

// Count returns the number of findings of a commit.
func Count(ctx context.Context, repoID int64, sha string) (int64, error) {
	return atCommit(ctx, repoID, sha).Count(new(Finding))
}

// Find returns one page of the findings of a commit in import order.
func Find(ctx context.Context, repoID int64, sha string, opts db.ListOptions) ([]*Finding, error) {
	var res []*Finding
	sess := atCommit(ctx, repoID, sha)
	db.SetSessionPagination(sess, &opts)
	return res, sess.OrderBy("id").Find(&res)
}

// Get returns one finding of a commit, or util.ErrNotExist.
func Get(ctx context.Context, repoID int64, sha string, id int64) (*Finding, error) {
	f := new(Finding)
	has, err := atCommit(ctx, repoID, sha).And("id = ?", id).Get(f)
	if err != nil {
		return nil, err
	} else if !has {
		return nil, util.ErrNotExist
	}
	return f, nil
}

// FindByPaths returns the findings of a commit in the given files in import order, without the rule descriptions.
func FindByPaths(ctx context.Context, repoID int64, sha string, paths []string) ([]*Finding, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	var res []*Finding
	return res, atCommit(ctx, repoID, sha).In("path", paths).Omit("description").OrderBy("id").Find(&res)
}

// DeleteRepoRows removes every finding of a repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Finding))
	return err
}
