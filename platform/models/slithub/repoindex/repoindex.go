// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package repoindex holds the copy of each repository's README text that the repository search reads
// (BR-SEARCH-01-023, W18-SEARCH01a D5).
package repoindex

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/refsearch"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// RepoReadme is the README of the default branch of a repository at CommitID.
type RepoReadme struct {
	RepoID      int64              `xorm:"pk"`
	CommitID    string             `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	Content     string             `xorm:"LONGTEXT"`
	UpdatedUnix timeutil.TimeStamp `xorm:"INDEX updated"`
}

// TableName names the table.
func (RepoReadme) TableName() string { return "slithub_repo_readme" }

func init() {
	db.RegisterModel(new(RepoReadme))
}

// Upsert stores the row of a repository. It runs outside a transaction: a row inserted meanwhile is updated.
func Upsert(ctx context.Context, repoID int64, commitID, content string) error {
	row := &RepoReadme{RepoID: repoID, CommitID: commitID, Content: content}
	update := func() (int64, error) {
		return db.GetEngine(ctx).Where("repo_id = ?", repoID).Cols("commit_id", "content", "updated_unix").Update(row)
	}
	if n, err := update(); err != nil || n > 0 {
		return err
	}
	if err := db.Insert(ctx, row); err != nil {
		_, err = update()
		return err
	}
	return nil
}

// Get returns the row of a repository.
func Get(ctx context.Context, repoID int64) (*RepoReadme, bool, error) {
	row := &RepoReadme{}
	has, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Get(row)
	return row, has, err
}

// DeleteRepoRows removes the row of a repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(RepoReadme))
	return err
}

// ReadmeCond selects the repositories of the repository table whose README holds words.
func ReadmeCond(words string) builder.Cond {
	return builder.In("`repository`.id", builder.Select("repo_id").From("slithub_repo_readme").Where(refsearch.Contains("content", words)))
}
