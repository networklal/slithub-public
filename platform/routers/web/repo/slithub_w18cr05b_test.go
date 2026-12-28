// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	pull_model "gitea.dev/models/pull"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A refused web reopen still moves the pull ref, so it cancels the schedule first (contract W18-CR05b, A-386 item 3).
func TestRefusedReopenCancelsAutoMerge(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, _ := contexttest.MockContext(t, "user2/repo1/pulls/3/comments")
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 1)
	ctx.SetPathParam("index", "3")

	_, err := db.GetEngine(ctx).ID(3).Cols("is_closed").Update(&issues_model.Issue{IsClosed: true})
	require.NoError(t, err)
	// another open request of the same branches refuses the reopen
	issue := &issues_model.Issue{RepoID: 1, Index: 99, PosterID: 2, Title: "other", IsPull: true}
	require.NoError(t, db.Insert(ctx, issue))
	require.NoError(t, db.Insert(ctx, &issues_model.PullRequest{IssueID: issue.ID, Index: 99, HeadRepoID: 1, BaseRepoID: 1, HeadBranch: "branch2", BaseBranch: "master"}))

	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	master, err := git.GetFullCommitID(ctx, repo, "refs/heads/master")
	require.NoError(t, err)
	head, err := git.GetFullCommitID(ctx, repo, "refs/heads/branch2")
	require.NoError(t, err)
	require.NoError(t, git.UpdateRef(ctx, repo, "refs/pull/3/head", master))
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, pull_model.ScheduleAutoMerge(ctx, doer, 2, repo_model.MergeStyleMerge, "m", false))

	web.SetForm(ctx, &forms.CreateCommentForm{Status: "reopen"})
	NewComment(ctx)

	scheduled, _, err := pull_model.GetScheduledMergeByPullID(ctx, 2)
	require.NoError(t, err)
	assert.False(t, scheduled)
	moved, err := git.GetFullCommitID(ctx, repo, "refs/pull/3/head")
	require.NoError(t, err)
	assert.Equal(t, head, moved)
}
