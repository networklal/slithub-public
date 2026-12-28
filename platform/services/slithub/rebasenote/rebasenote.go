// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package rebasenote records interface rebases for the request timeline (contract W18-CR05b, BR-CR-05-028).
package rebasenote

import (
	"context"

	issues_model "gitea.dev/models/issues"
	rebasenote_model "gitea.dev/models/slithub/rebasenote"
	"gitea.dev/modules/log"
)

// Record notes that the interface rebase of pr pushed commitID. The rebase is done, so an error is only logged.
func Record(ctx context.Context, pr *issues_model.PullRequest, commitID string) {
	if err := rebasenote_model.Insert(ctx, &rebasenote_model.Note{
		IssueID:    pr.IssueID,
		RepoID:     pr.BaseRepoID,
		CommitID:   commitID,
		BaseBranch: pr.BaseBranch,
	}); err != nil {
		log.Error("rebase note of %-v: %v", pr, err)
	}
}

// ForIssue maps commit ID to target branch; nil after a logged error.
func ForIssue(ctx context.Context, issueID int64) map[string]string {
	notes, err := rebasenote_model.ForIssue(ctx, issueID)
	if err != nil {
		log.Error("rebase notes of issue %d: %v", issueID, err)
	}
	return notes
}
