// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullaction // slithub: BR-CR-04-020

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	pull_model "gitea.dev/models/pull"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/gittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	issue_service "gitea.dev/services/issue"
	pull_service "gitea.dev/services/pull"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReopenMovesHead(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { unittest.PrepareTestEnv(t) })
	registry.Replace(nil)
	t.Cleanup(test.MockVariableValue(&pull_service.AddPullRequestToCheckQueue, func(int64) {}))
	ctx := t.Context()
	repo := gittest.Open(t, "user2/repo1.git")
	master := repo.Commit(repo.ID("refs/heads/master"), map[string]string{"CODEOWNERS": "d\\.txt @user4\n"})
	repo.Set(master, "refs/heads/master")
	approved := repo.Commit(master, map[string]string{"c.txt": "new"})
	repo.Set(approved, "refs/heads/branch2", "refs/pull/3/head")
	_, err := db.GetEngine(ctx).ID(2).Cols("merge_base").Update(&issues_model.PullRequest{MergeBase: master})
	require.NoError(t, err)
	pb := &git_model.ProtectedBranch{RepoID: 1, RuleName: "master", BlockOnCodeownerReviews: true}
	require.NoError(t, db.Insert(ctx, pb))
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
	require.NoError(t, issue.LoadRepo(ctx))
	review := &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerID: 4, IssueID: 3, CommitID: approved}
	require.NoError(t, db.Insert(ctx, review))
	require.NoError(t, pull_model.ScheduleAutoMerge(ctx, doer, 2, repo_model.MergeStyleMerge, "", false))

	require.NoError(t, issue_service.CloseIssue(ctx, issue, doer, ""))
	pushed := repo.Commit(approved, map[string]string{"d.txt": "owned"})
	repo.Set(pushed, "refs/heads/branch2")
	require.NoError(t, issue_service.ReopenIssue(ctx, issue, doer, ""))

	assert.Equal(t, pushed, repo.ID("refs/pull/3/head"))
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: review.ID}).Dismissed)
	unittest.AssertNotExistsBean(t, &pull_model.AutoMerge{PullID: 2})
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadIssue(ctx))
	assert.False(t, issue_service.HasAllRequiredCodeownerReviews(ctx, pb, pr))
	unittest.AssertExistsAndLoadBean(t, &issues_model.Comment{Type: issues_model.CommentTypePullRequestPush, IssueID: 3})
}
