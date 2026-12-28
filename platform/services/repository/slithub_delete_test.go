// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository // slithub: BR-ORG-03-005

import (
	"context"
	"fmt"
	"testing"
	"time"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/globallock"
	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/require"
)

func TestDeletePendingTransferOrder(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	repo.Status = repo_model.RepositoryPendingTransfer
	require.NoError(t, repo_model.UpdateRepositoryColsNoAutoTime(ctx, repo, "status"))
	require.NoError(t, db.Insert(ctx, &repo_model.RepoTransfer{RepoID: repo.ID, DoerID: repo.OwnerID, RecipientID: 4}))
	pending, err := repo_model.GetPendingRepositoryTransfer(ctx, repo)
	require.NoError(t, err)
	require.Positive(t, pending.ID)
	other := unittest.AssertExistsAndLoadBean(t, &repo_model.RepoTransfer{ID: 1, RepoID: 3})
	exists, err := git.IsRepositoryExist(ctx, repo)
	require.NoError(t, err)
	require.True(t, exists)

	requireKept := func() {
		t.Helper()
		restored, err := repo_model.GetPendingRepositoryTransfer(ctx, repo)
		require.NoError(t, err)
		require.Equal(t, pending, restored)
		kept, err := repo_model.GetRepositoryByID(ctx, repo.ID)
		require.NoError(t, err)
		require.Equal(t, repo.OwnerID, kept.OwnerID)
		require.Equal(t, repo_model.RepositoryPendingTransfer, kept.Status)
		exists, err := git.IsRepositoryExist(ctx, repo)
		require.NoError(t, err)
		require.True(t, exists)
	}
	key := getRepoWorkingLockKey(repo.ID)
	locked, release, err := globallock.TryLock(ctx, key)
	defer release()
	require.NoError(t, err)
	require.True(t, locked, "the test holds the working key")
	busyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	require.EqualError(t, DeleteRepositoryDirectly(busyCtx, repo.ID), "repository is busy")
	probe, releaseProbe, err := globallock.TryLock(ctx, key)
	releaseProbe()
	require.NoError(t, err)
	require.False(t, probe, "busy deletion leaves the holder's lock intact")
	requireKept()
	release()

	requireReleased := func() {
		t.Helper()
		locked, release, err := globallock.TryLock(ctx, key)
		defer release()
		require.NoError(t, err)
		require.True(t, locked, "deletion released the working key")
	}

	const stopAfterDelete = "x17l stop after pending transfer deletion"
	const trigger = "CREATE TRIGGER x17l_delete_order AFTER DELETE ON repo_transfer FOR EACH ROW"
	matchPending := fmt.Sprintf(" WHEN (OLD.id = %d AND OLD.repo_id = %d) ", pending.ID, repo.ID)
	// FAIL leaves the deleted row for the enclosing SQLite transaction to restore.
	create := []string{trigger + matchPending + fmt.Sprintf("BEGIN SELECT RAISE(FAIL, '%s'); END", stopAfterDelete)}
	drop := "DROP TRIGGER IF EXISTS x17l_delete_order"
	if setting.Database.Type.IsPostgreSQL() {
		create = []string{
			fmt.Sprintf("CREATE FUNCTION x17l_delete_order() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION '%s'; END; $$", stopAfterDelete),
			trigger + matchPending + "EXECUTE FUNCTION x17l_delete_order()",
		}
		drop = "DROP FUNCTION IF EXISTS x17l_delete_order() CASCADE"
	}
	dropTrigger := func() {
		_, err := db.GetEngine(context.WithoutCancel(ctx)).Exec(drop)
		require.NoError(t, err)
	}
	t.Cleanup(dropTrigger)
	for _, statement := range create {
		_, err := db.GetEngine(ctx).Exec(statement)
		require.NoError(t, err)
	}

	require.ErrorContains(t, DeleteRepositoryDirectly(ctx, repo.ID), stopAfterDelete)
	requireKept()
	requireReleased()

	dropTrigger()
	require.NoError(t, DeleteRepositoryDirectly(ctx, repo.ID))
	requireReleased()
	_, err = repo_model.GetRepositoryByID(ctx, repo.ID)
	require.True(t, repo_model.IsErrRepoNotExist(err))
	count, err := db.GetEngine(ctx).Where("repo_id = ?", repo.ID).Count(new(repo_model.RepoTransfer))
	require.NoError(t, err)
	require.Zero(t, count)
	unrelated := unittest.AssertExistsAndLoadBean(t, &repo_model.RepoTransfer{ID: other.ID, RepoID: other.RepoID})
	require.Equal(t, other, unrelated)
	exists, err = git.IsRepositoryExist(ctx, repo)
	require.NoError(t, err)
	require.False(t, exists, "successful deletion removes the repository on disk")
}
