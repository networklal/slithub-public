// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestStartTransferRepoLimit (BR-REPO-01-020 Rule 2, D13): the start of a transfer checks the repository limit of the
// target like the accept does; site administrators are not limited.
func TestStartTransferRepoLimit(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { unittest.PrepareTestEnv(t) })
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // owner of org3, no site administrator
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	setLimit := func(limit int) {
		_, err := db.GetEngine(ctx).ID(org.ID).Cols("max_repo_creation").Update(&user_model.User{MaxRepoCreation: limit})
		require.NoError(t, err)
		org = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	}
	load := func(id int64) *repo_model.Repository {
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		require.NoError(t, repo.LoadOwner(ctx))
		return repo
	}

	setLimit(org.NumRepos)
	err := StartRepositoryTransfer(ctx, doer, org, load(2), nil)
	require.True(t, IsRepositoryLimitReached(err), "%v", err)
	assert.Equal(t, int64(2), load(2).OwnerID, "the repository keeps its owner")

	setLimit(-1)
	require.NoError(t, StartRepositoryTransfer(ctx, doer, org, load(2), nil))
	assert.Equal(t, org.ID, load(2).OwnerID)

	setLimit(org.NumRepos)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.NoError(t, StartRepositoryTransfer(ctx, admin, org, load(1), nil))
	assert.Equal(t, org.ID, load(1).OwnerID)
}
