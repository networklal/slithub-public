// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package snippet

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

func init() {
	db.RegisterModel(new(Finding))
}

// Finding is one secret pattern found in a snippet (contract W18-COLLAB03c D2, BR-COLLAB-03-029). It never holds the
// matched value. CommitSHA and Path are empty for a finding in the title or description.
type Finding struct {
	ID          int64              `xorm:"pk autoincr"`
	SnippetID   int64              `xorm:"INDEX NOT NULL"`
	CommitSHA   string             `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	Path        string             `xorm:"TEXT"`
	Pattern     string             `xorm:"VARCHAR(50) NOT NULL DEFAULT ''"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

func (Finding) TableName() string { return "slithub_snippet_finding" }

// InsertFinding stores f.
func InsertFinding(ctx context.Context, f *Finding) error { return db.Insert(ctx, f) }

// FindingExists reports whether the snippet holds a finding of this commit, path and pattern.
func FindingExists(ctx context.Context, snippetID int64, commit, path, pattern string) (bool, error) {
	return db.GetEngine(ctx).Where("snippet_id = ? AND commit_sha = ? AND path = ? AND pattern = ?", snippetID, commit, path, pattern).
		Exist(new(Finding))
}

// ListFindings returns the newest limit findings of a snippet and their total.
func ListFindings(ctx context.Context, snippetID int64, limit int) ([]*Finding, int64, error) {
	var list []*Finding
	total, err := db.GetEngine(ctx).Where("snippet_id = ?", snippetID).Desc("id").Limit(limit).FindAndCount(&list)
	return list, total, err
}

// DeleteFindings deletes the findings of the owner's snippets; a subquery, so no parameter limit of the database
// applies. It runs before the snippets go.
func DeleteFindings(ctx context.Context, ownerID int64) error {
	_, err := db.GetEngine(ctx).In("snippet_id", builder.Select("id").From("slithub_snippet").Where(builder.Eq{"owner_id": ownerID})).Delete(new(Finding))
	return err
}
