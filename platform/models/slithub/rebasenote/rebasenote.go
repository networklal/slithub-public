// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package rebasenote keeps which commits a change request got by an interface rebase, so the timeline can say so
// (contract W18-CR05b, BR-CR-05-028).
package rebasenote

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// Note is one interface rebase.
type Note struct {
	ID          int64              `xorm:"pk autoincr"`
	IssueID     int64              `xorm:"INDEX NOT NULL"`
	RepoID      int64              `xorm:"INDEX NOT NULL"`
	CommitID    string             `xorm:"VARCHAR(64) NOT NULL"`
	BaseBranch  string             `xorm:"VARCHAR(255) NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

func (Note) TableName() string { return "slithub_rebase_note" }

func init() {
	db.RegisterModel(new(Note))
}

// Insert stores one note.
func Insert(ctx context.Context, n *Note) error {
	return db.Insert(ctx, n)
}

// ForIssue maps the rewritten head commit of each rebase of the request to the branch it was rebased onto.
func ForIssue(ctx context.Context, issueID int64) (map[string]string, error) {
	var list []*Note
	if err := db.GetEngine(ctx).Where("issue_id = ?", issueID).Find(&list); err != nil {
		return nil, err
	}
	notes := make(map[string]string, len(list))
	for _, n := range list {
		notes[n.CommitID] = n.BaseBranch
	}
	return notes, nil
}

// DeleteRepoRows removes the notes of a deleted repository.
func DeleteRepoRows(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(Note))
	return err
}
