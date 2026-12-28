// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package branchdelete counts the open pull requests a branch deletion touches (contract W18-CR07, BR-CR-07-022):
// counts only, one grouped query per direction (SEC-05).
package branchdelete

import (
	"context"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
)

type countRow struct {
	Branch string `xorm:"branch"`
	N      int    `xorm:"n"`
}

func count(ctx context.Context, branchCol, repoCol string, flowGithubOnly bool, repoID int64, names []string) (map[string]int, error) {
	out := map[string]int{}
	if len(names) == 0 {
		return out, nil
	}
	sess := db.GetEngine(ctx).Table("pull_request").
		Select("pull_request."+branchCol+" AS branch, COUNT(*) AS n").
		Join("INNER", "issue", "issue.id = pull_request.issue_id").
		Where("pull_request."+repoCol+" = ? AND pull_request.has_merged = ? AND issue.is_closed = ?", repoID, false, false).
		In("pull_request."+branchCol, names)
	if flowGithubOnly {
		sess = sess.And("pull_request.flow = ?", issues_model.PullRequestFlowGithub)
	}
	var rows []countRow
	if err := sess.GroupBy("pull_request." + branchCol).Find(&rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.Branch] = r.N
	}
	return out, nil
}

// OpenHeads counts, per branch name, the open unmerged pull requests of the GitHub flow that use the branch of
// repository repoID as head (the predicate of issues_model.GetUnmergedPullRequestsByHeadInfo), whatever their base repository.
func OpenHeads(ctx context.Context, repoID int64, names []string) (map[string]int, error) {
	return count(ctx, "head_branch", "head_repo_id", true, repoID, names)
}

// OpenBases counts, per branch name, the open unmerged pull requests of every flow that have the branch of repository
// repoID as base (the predicate of issues_model.GetUnmergedPullRequestsByBaseInfo).
func OpenBases(ctx context.Context, repoID int64, names []string) (map[string]int, error) {
	return count(ctx, "base_branch", "base_repo_id", false, repoID, names)
}
