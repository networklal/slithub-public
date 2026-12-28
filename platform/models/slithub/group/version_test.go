// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"
	"errors"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func resetVersionTest(t *testing.T) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, Load(t.Context()))
}

func versionAt(t *testing.T, ctx context.Context) int64 {
	t.Helper()
	v, err := readVersion(ctx)
	require.NoError(t, err)
	return v
}

func TestLoadInsideTxDoesNotSwap(t *testing.T) {
	resetVersionTest(t)
	ctx := t.Context()
	before := versionAt(t, ctx)
	node := &GroupTree{OrgID: 84301, ParentID: 3, Segment: "x17c-rollback", Depth: 2}
	rollback := errors.New("rollback synthetic tree write")
	err := db.WithTx(ctx, func(ctx context.Context) error {
		require.NoError(t, Insert(ctx, node))
		require.NoError(t, Load(ctx))
		_, cached := grouptree.PathOf(node.OrgID)
		assert.False(t, cached)
		return rollback
	})
	require.ErrorIs(t, err, rollback)
	assert.Equal(t, before, versionAt(t, ctx))
	changed, err := ReloadIfChanged(ctx)
	require.NoError(t, err)
	assert.False(t, changed)
	_, cached := grouptree.PathOf(node.OrgID)
	assert.False(t, cached)
}

func TestVersionRaisedInsideTxSeenOnlyAfterCommit(t *testing.T) {
	resetVersionTest(t)
	ctx := t.Context()
	before := versionAt(t, ctx)
	require.Error(t, LockVersion(ctx))
	tx, committer, err := db.TxContext(ctx)
	require.NoError(t, err)
	defer committer.Close()
	require.NoError(t, LockVersion(tx))
	assert.Equal(t, before, versionAt(t, tx), "acquiring the lock does not increment the counter")
	node := &GroupTree{OrgID: 84302, ParentID: 3, Segment: "x17c-commit", Depth: 2}
	require.NoError(t, Insert(tx, node))
	assert.Greater(t, versionAt(t, tx), before)
	assertPendingVersionNotLoaded(t, tx, node.OrgID)

	require.NoError(t, committer.Commit())
	changed, err := ReloadIfChanged(ctx)
	require.NoError(t, err)
	require.True(t, changed)
	path, cached := grouptree.PathOf(node.OrgID)
	assert.True(t, cached)
	assert.Equal(t, "org3/x17c-commit", path)
}

func assertPendingVersionNotLoaded(t *testing.T, tx context.Context, orgID int64) {
	t.Helper()
	changed, err := ReloadIfChanged(tx)
	require.NoError(t, err)
	assert.False(t, changed, "a poll inside the transaction is a no-op")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	changed, err = ReloadIfChanged(ctx)
	require.NoError(t, err)
	assert.False(t, changed, "an independent poll cannot see the uncommitted version")
	_, cached := grouptree.PathOf(orgID)
	assert.False(t, cached)
}

func TestEveryWriterRaisesVersion(t *testing.T) {
	resetVersionTest(t)
	ctx := t.Context()
	org := &user_model.User{Name: "x17c-version-owner", LowerName: "x17c-version-owner", Type: user_model.UserTypeOrganization}
	require.NoError(t, db.Insert(ctx, org))
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: 84311, ParentID: 3, Segment: "x17c-move", Depth: 2}))
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: 84312, ParentID: 84311, Segment: "x17c-depth", Depth: 3}))
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: 84313, ParentID: 3, Segment: "x17c-detach", Depth: 2}))
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: 84314, ParentID: 3, Segment: "x17c-delete", Depth: 2}))
	require.NoError(t, insertDeletionFixture(ctx, 84320))
	require.NoError(t, Load(ctx))

	for _, c := range []struct {
		name  string
		write func(context.Context) error
	}{
		{"Insert", func(ctx context.Context) error {
			return Insert(ctx, &GroupTree{OrgID: 84315, ParentID: 3, Segment: "x17c-insert", Depth: 2})
		}},
		{"SetInternalName", func(ctx context.Context) error { return SetInternalName(ctx, org.ID) }},
		{"Move", func(ctx context.Context) error { return Move(ctx, 84311, 6, "x17c-move", 2) }},
		{"AddRedirect", func(ctx context.Context) error { return AddRedirect(ctx, "x17c-old/path", 84311) }},
		{"DeleteRedirect", func(ctx context.Context) error { return DeleteRedirect(ctx, "x17c-absent/path") }},
		{"DeleteRedirectsUnder", func(ctx context.Context) error { return DeleteRedirectsUnder(ctx, "x17c-absent/") }},
		{"DeleteNode", func(ctx context.Context) error { return DeleteNode(ctx, 84314) }},
		{"shiftDepth", func(ctx context.Context) error { return shiftDepth(ctx, 84311, 1) }},
		{"Attach", func(ctx context.Context) error { return Attach(ctx, 84316, 3, "x17c-attach", 2) }},
		{"Detach", func(ctx context.Context) error { return Detach(ctx, 84313) }},
		{"InsertDeletion", func(ctx context.Context) error { return insertDeletionFixture(ctx, 84321) }},
		{"DeleteDeletion", func(ctx context.Context) error {
			_, err := DeleteDeletion(ctx, 84321, []int64{84321})
			return err
		}},
		{"DropDeletions", func(ctx context.Context) error { return DropDeletions(ctx, []int64{84320}) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := versionAt(t, ctx)
			require.NoError(t, db.WithTx(ctx, c.write))
			assert.Greater(t, versionAt(t, ctx), before)
		})
	}
}

func insertDeletionFixture(ctx context.Context, orgID int64) error {
	_, err := InsertDeletion(ctx, &GroupDeletion{OrgID: orgID}, []int64{orgID})
	return err
}

func TestWriterOutsideTxRaisesWithItsWrites(t *testing.T) {
	resetVersionTest(t)
	ctx := t.Context()
	require.False(t, db.InTransaction(ctx))
	node := &GroupTree{OrgID: 84330, ParentID: 3, Segment: "x17c-duplicate", Depth: 2}
	require.NoError(t, Insert(ctx, node))
	before := versionAt(t, ctx)
	require.Error(t, Insert(ctx, node))
	assert.Equal(t, before, versionAt(t, ctx), "a rejected insert rolls back the increment")

	const orgID = 84331
	require.NoError(t, insertDeletionFixture(ctx, orgID))
	require.NoError(t, db.Insert(ctx, &GroupDeletionRepo{OrgID: orgID, RepoID: 84332}))
	require.NoError(t, Load(ctx))
	require.True(t, grouptree.IsPendingDeletion(orgID))
	before = versionAt(t, ctx)
	require.NoError(t, DropDeletions(ctx, []int64{orgID}))
	assert.Equal(t, before+1, versionAt(t, ctx))
	unittest.AssertNotExistsBean(t, &GroupDeletion{OrgID: orgID}, unittest.OrderBy("org_id"))
	unittest.AssertNotExistsBean(t, &GroupDeletionRepo{OrgID: orgID}, unittest.OrderBy("repo_id"))
	changed, err := ReloadIfChanged(ctx)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.False(t, grouptree.IsPendingDeletion(orgID))
}

func TestLongTransactionCommitNotLost(t *testing.T) {
	resetVersionTest(t)
	ctx := t.Context()
	tx, committer, err := db.TxContext(ctx)
	require.NoError(t, err)
	defer committer.Close()
	node := &GroupTree{OrgID: 84340, ParentID: 3, Segment: "x17c-later-commit", Depth: 2}
	require.NoError(t, Insert(tx, node))
	assertPendingVersionNotLoaded(t, tx, node.OrgID)
	require.NoError(t, Insert(tx, &GroupTree{OrgID: 84341, ParentID: node.OrgID, Segment: "child", Depth: 3}))
	assertPendingVersionNotLoaded(t, tx, node.OrgID)

	require.NoError(t, committer.Commit())
	changed, err := ReloadIfChanged(ctx)
	require.NoError(t, err)
	require.True(t, changed)
	path, cached := grouptree.PathOf(84341)
	assert.True(t, cached)
	assert.Equal(t, "org3/x17c-later-commit/child", path)
}

func TestConcurrentLoadsStayConsistent(t *testing.T) {
	resetVersionTest(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	oldReadTree, releaseOld, newStarted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	oldDone, newDone := make(chan error, 1), make(chan error, 1)
	workers := []<-chan error{oldDone}
	defer func() {
		cancel()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		for _, done := range workers {
			select {
			case <-done:
			case <-timer.C:
				t.Error("a load did not finish during cleanup")
				return
			}
		}
	}()
	go func() {
		defer close(oldDone)
		oldDone <- load(ctx, func(ctx context.Context) error {
			close(oldReadTree)
			select {
			case <-releaseOld:
				return loadPending(ctx)
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-oldReadTree:
	case <-ctx.Done():
		t.Fatal("older load did not reach the barrier after reading the tree")
	}
	if loadMu.TryLock() {
		loadMu.Unlock()
		t.Error("the older load must retain the refresh lock after reading its tree")
	}

	const childID = 84351
	require.NoError(t, db.WithTx(ctx, func(ctx context.Context) error {
		if err := Insert(ctx, &GroupTree{OrgID: childID, ParentID: 3, Segment: "x17c-overlap", Depth: 2}); err != nil {
			return err
		}
		return insertDeletionFixture(ctx, childID)
	}))
	wantVersion := versionAt(t, ctx)
	workers = append(workers, newDone)
	go func() {
		defer close(newDone)
		close(newStarted)
		newDone <- Load(ctx)
	}()
	select {
	case <-newStarted:
	case <-ctx.Done():
		t.Fatal("newer load did not start while the older load was paused")
	}
	close(releaseOld)
	for _, done := range workers {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-ctx.Done():
			t.Fatal("overlapping loads did not finish")
		}
	}

	path, cached := grouptree.PathOf(childID)
	assert.True(t, cached)
	assert.Equal(t, "org3/x17c-overlap", path)
	assert.True(t, grouptree.IsPendingDeletion(childID))
	assert.Equal(t, wantVersion, loadedVersion.Load())
}
