// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/services/slithub/adminflag/adminflagtest"
	user_service "gitea.dev/services/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// errHolderReleased ends the holding transaction with a rollback; it wrote nothing.
var errHolderReleased = errors.New("the holder is released")

// holdTreeVersion locks row 1 of the tree version in a transaction of its own (seeded when the unit database has none)
// and returns the backend of that transaction. release ends it and runs at the end of the test at the latest, before
// the cleanup of adminflagtest.Reset joins the calls of adminflagtest.Go.
func holdTreeVersion(t *testing.T) (holder int64, release func()) {
	t.Helper()
	ctx := context.WithoutCancel(t.Context())
	has, err := db.GetEngine(ctx).ID(1).Exist(new(slithub_group_model.TreeVersion))
	require.NoError(t, err)
	if !has {
		require.NoError(t, db.Insert(ctx, &slithub_group_model.TreeVersion{ID: 1}))
		t.Cleanup(func() { // the unit database starts without the seed again
			_, err := db.GetEngine(ctx).ID(1).Delete(new(slithub_group_model.TreeVersion))
			assert.NoError(t, err)
		})
	}
	ready, end, done := make(chan int64, 1), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- db.WithTx(ctx, func(ctx context.Context) error {
			if err := slithub_group_model.LockVersion(ctx); err != nil {
				return err
			}
			var pid int64
			if _, err := db.GetEngine(ctx).SQL("SELECT pg_backend_pid()").Get(&pid); err != nil {
				return err
			}
			ready <- pid
			<-end
			return errHolderReleased
		})
	}()
	var once sync.Once
	release = func() {
		once.Do(func() {
			close(end)
			select {
			case err := <-done:
				assert.ErrorIs(t, err, errHolderReleased, "the holder ended as released")
			case <-time.After(adminflagtest.Bound):
				assert.Fail(t, "the holder did not end")
			}
		})
	}
	t.Cleanup(release)
	select {
	case holder = <-ready:
	case <-done:
		require.FailNow(t, "the holder ended before it held the version row")
	case <-time.After(adminflagtest.Bound):
		require.FailNow(t, "the holder did not get the version row")
	}
	return holder, release
}

// waitOnHolder returns when a backend of this database waits on holder; it ends the test when the call behind done
// returns first or the bound passes. It reads a count only, never a session or its query. done comes from
// adminflagtest.Go, whose end adminflagtest.Reset joins through its own channel, so a value taken here blocks no join.
func waitOnHolder(t *testing.T, holder int64, done <-chan error) {
	t.Helper()
	for end := time.Now().Add(adminflagtest.Bound); ; time.Sleep(10 * time.Millisecond) {
		var n int64
		_, err := db.GetEngine(t.Context()).SQL("SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND CAST(? AS integer) = ANY(pg_blocking_pids(pid))", holder).Get(&n)
		require.NoError(t, err)
		if n > 0 {
			return
		}
		select {
		case <-done: // adminflagtest.Reset still joins the goroutine
			require.FailNow(t, "the call ended without waiting on the version holder")
		default:
		}
		require.True(t, time.Now().Before(end), "the call did not wait on the version holder within the bound")
	}
}

// TestRenameChangeLocksVersionBeforeAccount (X17c amendment, A-311): a SCIM change with a userName waits for the tree
// version row before it locks the account, so it never holds an account row that a transfer acceptance, which holds the
// version row, needs. The change then commits completely.
func TestRenameChangeLocksVersionBeforeAccount(t *testing.T) {
	if !setting.Database.Type.IsPostgreSQL() {
		t.Skip("the row lock order is observable on PostgreSQL only; SQLite has one writer")
	}
	s := newScene(t)
	holder, release := holdTreeVersion(t)
	done := adminflagtest.Go(func() error {
		_, err := s.change()
		return err
	})

	waitOnHolder(t, holder, done)
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		_, err := db.GetEngine(ctx).Exec(`SELECT id FROM "user" WHERE id = ? FOR UPDATE NOWAIT`, s.u.ID)
		return err
	}), "the waiting change holds no account row")

	release()
	require.NoError(t, adminflagtest.Wait(t, done, "the change"))
	s.isNew(t)
}

// TestRenameUserLocksVersionBeforeRepositories (X17c amendment, A-311): an ordinary rename waits for the tree version
// row before it locks a repository row, so it never holds one that a transfer acceptance, which holds the version row,
// needs. It lives here beside the SCIM case to share the holder; adminflagtest.Reset joins the rename after the release.
func TestRenameUserLocksVersionBeforeRepositories(t *testing.T) {
	if !setting.Database.Type.IsPostgreSQL() {
		t.Skip("the row lock order is observable on PostgreSQL only; SQLite has one writer")
	}
	adminflagtest.Reset(t)
	ctx := context.WithoutCancel(t.Context())
	u := &user_model.User{Name: "x17c-lock-old", Email: "x17c-lock-old@example.org", Passwd: util.CryptoRandomString(24)}
	require.NoError(t, user_model.CreateUser(ctx, u, &user_model.Meta{}))
	repo := &repo_model.Repository{OwnerID: u.ID, OwnerName: u.Name, Name: "x17c-kept", LowerName: "x17c-kept"}
	require.NoError(t, db.Insert(ctx, repo))
	const newName = "x17c-lock-new"

	holder, release := holdTreeVersion(t)
	done := adminflagtest.Go(func() error { return user_service.RenameUser(ctx, u, newName, u) })

	waitOnHolder(t, holder, done)
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		_, err := db.GetEngine(ctx).Exec("SELECT id FROM repository WHERE owner_id = ? FOR UPDATE NOWAIT", u.ID)
		return err
	}), "the waiting rename holds no repository row")

	release()
	require.NoError(t, adminflagtest.Wait(t, done, "the rename"))
	unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: u.ID, Name: newName, LowerName: newName})
	assert.Equal(t, newName, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repo.ID}).OwnerName)
}
