// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	repo_service "gitea.dev/services/repository"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBlockSkipsVanishedTransfer(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	blocker := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	blockee := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	first := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1, OwnerID: blocker.ID})
	second := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2, OwnerID: blocker.ID})
	require.NoError(t, repo_model.CreatePendingRepositoryTransfer(ctx, blocker, blockee, first.ID, nil, false))
	require.NoError(t, repo_model.CreatePendingRepositoryTransfer(ctx, blocker, blockee, second.ID, nil, false))
	stale, err := repo_model.GetPendingRepositoryTransfer(ctx, first)
	require.NoError(t, err)
	pending, err := repo_model.GetPendingRepositoryTransfer(ctx, second)
	require.NoError(t, err)
	require.NoError(t, repo_service.CancelRepositoryTransfer(ctx, new(*stale), blocker))
	require.NoError(t, user_model.FollowUser(ctx, blocker, blockee))
	require.True(t, user_model.IsFollowing(ctx, blocker.ID, blockee.ID))

	// Supply the already-loaded list inside the same transaction shape used by BlockUser.
	require.NoError(t, db.WithTx(ctx, func(ctx context.Context) error {
		if err := user_model.UnfollowUser(ctx, blocker.ID, blockee.ID); err != nil {
			return err
		}
		if err := cancelPendingTransfers(ctx, blocker, []*repo_model.RepoTransfer{stale, pending}); err != nil {
			return err
		}
		return db.Insert(ctx, &user_model.Blocking{BlockerID: blocker.ID, BlockeeID: blockee.ID})
	}))

	assert.False(t, user_model.IsFollowing(ctx, blocker.ID, blockee.ID), "the earlier write was committed")
	unittest.AssertNotExistsBean(t, &repo_model.RepoTransfer{ID: pending.ID})
	after := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: second.ID})
	assert.Equal(t, repo_model.RepositoryReady, after.Status, "the later live transfer was cancelled")
	assert.True(t, user_model.IsUserBlockedBy(ctx, blockee, blocker.ID), "the final block record was committed")
}

func TestBlockTransferReadFailureAborts(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	blocker := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	blockee := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.NoError(t, user_model.FollowUser(ctx, blocker, blockee))
	require.True(t, user_model.IsFollowing(ctx, blocker.ID, blockee.ID))
	broken := &repo_model.RepoTransfer{ID: 1, RepoID: 999999, DoerID: blocker.ID, RecipientID: blockee.ID}

	err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := user_model.UnfollowUser(ctx, blocker.ID, blockee.ID); err != nil {
			return err
		}
		return cancelPendingTransfers(ctx, blocker, []*repo_model.RepoTransfer{broken})
	})
	require.True(t, repo_model.IsErrRepoNotExist(err), "a repository lookup failure is not a vanished transfer")
	assert.True(t, user_model.IsFollowing(ctx, blocker.ID, blockee.ID), "the earlier write was rolled back")
	assert.False(t, user_model.IsUserBlockedBy(ctx, blockee, blocker.ID))
}
