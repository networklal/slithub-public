// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo_test

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestListsHidePendingRepositories (BR-REPO-01-027, contract W18-REPO01a 1.2, H6 and H9): the starred, watched and team
// repository lists, their counts and the code-search repository set leave out a repository pending deletion; a live
// repository of the same lists stays.
func TestListsHidePendingRepositories(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const viewerID, ownerID, pending, live = 5, 2, 1, 4 // user5 views the public repositories repo1 (user2) and repo4 (user5)
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: viewerID, RepoID: pending}))
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: viewerID, RepoID: live}))
	require.NoError(t, db.Insert(ctx, &repo_model.Watch{UserID: viewerID, RepoID: pending, Mode: repo_model.WatchModeNormal}))
	require.NoError(t, db.Insert(ctx, &repo_model.Watch{UserID: viewerID, RepoID: live, Mode: repo_model.WatchModeNormal}))
	require.NoError(t, db.Insert(ctx, &organization.TeamRepo{OrgID: 3, TeamID: 1, RepoID: pending}))
	require.NoError(t, db.Insert(ctx, &organization.TeamRepo{OrgID: 3, TeamID: 1, RepoID: live}))
	viewer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: viewerID})

	lists := func() (starred, watched, team, code []*repo_model.Repository, watchedTotal, teamTotal int64, codeIDs []int64) {
		var err error
		starred, err = repo_model.GetStarredRepos(ctx, &repo_model.StarredReposOptions{StarrerID: viewerID, IncludePrivate: true, Actor: viewer})
		require.NoError(t, err)
		watched, watchedTotal, err = repo_model.GetWatchedRepos(ctx, &repo_model.WatchedReposOptions{WatcherID: viewerID, IncludePrivate: true, Actor: viewer})
		require.NoError(t, err)
		opts := &repo_model.SearchTeamRepoOptions{TeamID: 1, SlithubHidePending: true}
		team, err = repo_model.GetTeamRepositories(ctx, opts)
		require.NoError(t, err)
		teamTotal, err = repo_model.CountTeamRepositories(ctx, opts)
		require.NoError(t, err)
		codeIDs, err = repo_model.FindUserCodeAccessibleRepoIDs(ctx, viewer)
		require.NoError(t, err)
		return
	}

	// control: before the deletion both repositories are listed, so the absences below come from the pending row
	starred, watched, team, _, watchedTotal, teamTotal, codeIDs := lists()
	for _, ids := range [][]int64{repoIDs(starred), repoIDs(watched), repoIDs(team), codeIDs} {
		assert.Contains(t, ids, int64(pending))
		assert.Contains(t, ids, int64(live))
	}
	beforeWatched, beforeTeam := watchedTotal, teamTotal

	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: pending, DeletedBy: ownerID, DeletedUnix: 1, DueUnix: 2}))
	starred, watched, team, _, watchedTotal, teamTotal, codeIDs = lists()
	assert.NotContains(t, repoIDs(starred), int64(pending), "starred list")
	assert.Contains(t, repoIDs(starred), int64(live))
	assert.NotContains(t, repoIDs(watched), int64(pending), "watched list")
	assert.Contains(t, repoIDs(watched), int64(live))
	assert.Equal(t, beforeWatched-1, watchedTotal, "watched count")
	assert.NotContains(t, repoIDs(team), int64(pending), "team list")
	assert.Contains(t, repoIDs(team), int64(live))
	assert.Equal(t, beforeTeam-1, teamTotal, "team count")
	assert.NotContains(t, codeIDs, int64(pending), "code-search repository set")
	assert.Contains(t, codeIDs, int64(live))

	// the team list without the option is the internal view (permission recalculation, team removal): it keeps the repository
	internal, err := repo_model.GetTeamRepositories(ctx, &repo_model.SearchTeamRepoOptions{TeamID: 1})
	require.NoError(t, err)
	assert.Contains(t, repoIDs(internal), int64(pending))

	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: ownerID})
	owned, err := repo_model.FindUserCodeAccessibleOwnerRepoIDs(ctx, ownerID, owner)
	require.NoError(t, err)
	assert.NotContains(t, owned, int64(pending))
	assert.Contains(t, owned, int64(2)) // user2's other repository
}

// TestCountStarsNotPending (H6): the star total of the starred lists and the profile badge drops when a starred
// repository becomes pending.
func TestCountStarsNotPending(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: 5, RepoID: 1}))
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: 5, RepoID: 4}))
	before, err := repo_model.CountStarsNotPending(ctx, 5)
	require.NoError(t, err)
	require.EqualValues(t, 2, before)

	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	after, err := repo_model.CountStarsNotPending(ctx, 5)
	require.NoError(t, err)
	assert.EqualValues(t, 1, after)
}
