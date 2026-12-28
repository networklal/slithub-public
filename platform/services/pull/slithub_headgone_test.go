// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull

import (
	"testing"

	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-CR-07-022: deleting the head branch closes the request although it depends on an open issue.
func TestAdjustPullsClosesBlockedPullWhenHeadDeleted(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadIssue(t.Context()))
	require.NoError(t, pr.LoadHeadRepo(t.Context()))
	require.NoError(t, pr.Issue.LoadRepo(t.Context()))
	issues := pr.Issue.Repo.MustGetUnit(t.Context(), unit.TypeIssues)
	issues.IssuesConfig().EnableDependencies = true
	require.NoError(t, repo_model.UpdateRepoUnitConfig(t.Context(), issues))
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	dep := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 1})
	require.False(t, dep.IsClosed)
	require.NoError(t, issues_model.CreateIssueDependency(t.Context(), doer, pr.Issue, dep))

	_, err := issues_model.CloseIssue(t.Context(), pr.Issue, doer)
	require.True(t, issues_model.IsErrDependenciesLeft(err), "a manual close keeps the dependency rule")

	require.NoError(t, AdjustPullsCausedByBranchDeleted(t.Context(), doer, pr.HeadRepo, pr.HeadBranch))
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: pr.IssueID}).IsClosed)
	for _, typ := range []issues_model.CommentType{issues_model.CommentTypeClose, issues_model.CommentTypeDeleteBranch} {
		unittest.AssertExistsAndLoadBean(t, &issues_model.Comment{IssueID: pr.IssueID, Type: typ})
	}
}
