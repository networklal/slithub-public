// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package automerge

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	pull_model "gitea.dev/models/pull"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pull request 2 is the open request branch2 into master of repo1 (owner user2)
func load(t *testing.T) *issues_model.PullRequest {
	t.Helper()
	return unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
}

func schedule(t *testing.T) {
	t.Helper()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, pull_model.ScheduleAutoMerge(t.Context(), doer, 2, repo_model.MergeStyleMerge, "m", false))
}

func scheduled(t *testing.T) bool {
	t.Helper()
	ok, _, err := pull_model.GetScheduledMergeByPullID(t.Context(), 2)
	require.NoError(t, err)
	return ok
}

func cancelComments(t *testing.T) []*issues_model.Comment {
	t.Helper()
	var list []*issues_model.Comment
	require.NoError(t, db.GetEngine(t.Context()).Where("issue_id = ? AND type = ?", 3, issues_model.CommentTypePRUnScheduledToAutoMerge).Asc("id").Find(&list))
	return list
}

func TestCancel(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	schedule(t)
	ok, err := Cancel(t.Context(), nil, load(t), ReasonPush) // loaded without Issue and BaseRepo
	require.NoError(t, err)
	assert.True(t, ok)
	assert.False(t, scheduled(t))
	list := cancelComments(t)
	require.Len(t, list, 1)
	assert.Equal(t, ReasonPush, list[0].Content)
	assert.EqualValues(t, user_model.GhostUserID, list[0].PosterID)

	ok, err = Cancel(t.Context(), nil, load(t), ReasonPush)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Len(t, cancelComments(t), 1)
}

func TestCancelIfHeadMoves(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	pr := load(t)
	require.NoError(t, pr.LoadBaseRepo(ctx))
	head, err := git.GetFullCommitID(ctx, pr.BaseRepo, "refs/heads/branch2")
	require.NoError(t, err)
	master, err := git.GetFullCommitID(ctx, pr.BaseRepo, "refs/heads/master")
	require.NoError(t, err)

	// the ref is at the head branch: the schedule stays
	require.NoError(t, git.UpdateRef(ctx, pr.BaseRepo, pr.GetGitHeadRefName(), head))
	schedule(t)
	require.NoError(t, CancelIfHeadMoves(ctx, 2, load(t)))
	assert.True(t, scheduled(t))

	// the branch moved; the request is loaded without HeadRepo and BaseRepo
	require.NoError(t, git.UpdateRef(ctx, pr.BaseRepo, pr.GetGitHeadRefName(), master))
	require.NoError(t, CancelIfHeadMoves(ctx, 2, load(t)))
	assert.False(t, scheduled(t))

	// a head that cannot be read cancels too
	require.NoError(t, git.UpdateRef(ctx, pr.BaseRepo, pr.GetGitHeadRefName(), head))
	schedule(t)
	gone := load(t)
	gone.HeadBranch = "no-such-branch"
	require.NoError(t, CancelIfHeadMoves(ctx, 2, gone))
	assert.False(t, scheduled(t))
	assert.Len(t, cancelComments(t), 2)
}

func permOf(t *testing.T, userID int64, pr *issues_model.PullRequest) (*user_model.User, access_model.Permission) {
	t.Helper()
	require.NoError(t, pr.LoadBaseRepo(t.Context()))
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: userID})
	perm, err := access_model.GetDoerRepoPermission(t.Context(), pr.BaseRepo, user)
	require.NoError(t, err)
	return user, perm
}

func TestMayCancel(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	pr := load(t)
	require.NoError(t, pr.LoadIssue(t.Context()))
	pr.Issue.PosterID = 5 // the author has no write access
	require.NoError(t, db.Insert(t.Context(), &repo_model.Collaboration{RepoID: 1, UserID: 8, Mode: perm_model.AccessModeWrite}))
	require.NoError(t, db.Insert(t.Context(), &access_model.Access{RepoID: 1, UserID: 8, Mode: perm_model.AccessModeWrite}))

	may := func(userID, scheduler int64) bool {
		user, perm := permOf(t, userID, pr)
		return MayCancel(t.Context(), user, pr, perm, scheduler)
	}
	assert.True(t, may(4, 4), "scheduler")
	assert.True(t, may(5, 4), "author")
	assert.True(t, may(8, 4), "write collaborator")
	assert.True(t, may(2, 4), "repository administrator")
	assert.False(t, may(4, 2), "reader")
	assert.False(t, MayCancel(t.Context(), nil, pr, access_model.Permission{}, 4))
	actions := user_model.NewActionsUser()
	assert.False(t, MayCancel(t.Context(), actions, pr, access_model.Permission{}, actions.ID), "shared Actions user as scheduler")
	pr.Issue.PosterID = actions.ID
	assert.False(t, MayCancel(t.Context(), actions, pr, access_model.Permission{}, 4), "shared Actions user as author")
	pr.Issue.PosterID, pr.Issue.OriginalAuthorID = 5, 100
	assert.False(t, may(5, 4), "poster of a migrated request")
}

func TestShowCancel(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	pr := load(t)
	require.NoError(t, pr.LoadIssue(t.Context()))
	pr.Issue.PosterID = 5
	author, perm := permOf(t, 5, pr)
	assert.False(t, ShowCancel(t.Context(), author, pr, perm, false), "no schedule")
	schedule(t)
	assert.False(t, ShowCancel(t.Context(), author, pr, perm, true), "has the merge form")
	assert.True(t, ShowCancel(t.Context(), author, pr, perm, false))
}
