// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repodeletion_test

import (
	"testing"

	_ "gitea.dev/models"             // registers the tables of the fixtures
	"gitea.dev/models/db"
	_ "gitea.dev/models/perm/access" // registers the access table SearchRepository joins
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPendingHidden(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, repodeletion.Insert(ctx, &repodeletion.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))

	_, err := repo_model.GetRepositoryByName(ctx, 2, "repo1")
	assert.True(t, repo_model.IsErrRepoNotExist(err))
	_, err = repo_model.GetRepositoryByOwnerAndName(ctx, "user2", "repo1")
	assert.True(t, repo_model.IsErrRepoNotExist(err))
	repos, _, err := repo_model.SearchRepository(ctx, repo_model.SearchRepoOptions{OwnerID: 2, Private: true, Keyword: "repo1"})
	require.NoError(t, err)
	for _, r := range repos {
		assert.NotEqual(t, int64(1), r.ID)
	}

	r, err := repo_model.GetRepositoryByID(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, "repo1", r.Name)
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	owned, _, err := repo_model.GetUserRepositories(ctx, repo_model.SearchRepoOptions{Actor: user2, Private: true})
	require.NoError(t, err)
	found := false
	for _, o := range owned {
		found = found || o.ID == 1
	}
	assert.True(t, found)
	exist, err := repo_model.IsRepositoryModelExist(ctx, user2, "repo1")
	require.NoError(t, err)
	assert.True(t, exist)

	// a live repository of the same owner stays visible
	_, err = repo_model.GetRepositoryByOwnerAndName(ctx, "user2", "repo2")
	assert.NoError(t, err)

	// a redirect of an old name (fixture repo_redirect 1: user2/oldrepo1 -> 1) does not lead to the pending
	// repository (SSH, Git HTTP, web and API)
	require.NoError(t, db.Insert(ctx, &repo_model.Redirect{OwnerID: 2, LowerName: "oldrepo2", RedirectRepoID: 2}))
	_, err = repo_model.LookupRedirect(ctx, 2, "oldrepo1")
	assert.True(t, repo_model.IsErrRedirectNotExist(err))
	id, err := repo_model.LookupRedirect(ctx, 2, "oldrepo2")
	require.NoError(t, err)
	assert.Equal(t, int64(2), id)
}

func TestPendingIDByName(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, repodeletion.Insert(ctx, &repodeletion.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))

	id, err := repodeletion.PendingIDByName(ctx, 2, "REPO1")
	require.NoError(t, err)
	assert.Equal(t, int64(1), id)
	id, err = repodeletion.PendingIDByName(ctx, 2, "repo2") // not pending
	require.NoError(t, err)
	assert.Zero(t, id)
	id, err = repodeletion.PendingIDByName(ctx, 3, "repo1") // another owner
	require.NoError(t, err)
	assert.Zero(t, id)
}
