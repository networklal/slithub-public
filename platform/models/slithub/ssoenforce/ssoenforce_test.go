// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnforcingUnits(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, InsertEnforcement(ctx, 0, 1))
	require.NoError(t, InsertEnforcement(ctx, 3, 1))
	require.NoError(t, InsertEnforcement(ctx, 3, 1)) // a second insert is a no-op
	rows, err := EnforcingUnits(ctx, []int64{0, 3, 6})
	require.NoError(t, err)
	assert.Len(t, rows, 2)
	rows, err = EnforcingUnits(ctx, []int64{6}) // a sibling has no row
	require.NoError(t, err)
	assert.Empty(t, rows)
	require.NoError(t, DeleteEnforcement(ctx, 0))
	require.NoError(t, DeleteEnforcement(ctx, 3))
}

func TestAnyEnforcedCache(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	ResetCache()
	assert.False(t, AnyEnforced(ctx))
	require.NoError(t, InsertEnforcement(ctx, 3, 1))
	ResetCache()
	assert.True(t, AnyEnforced(ctx))
	// a delete behind the cache is not seen until a write resets it
	_, err := db.GetEngine(ctx).Where("owner_id = ?", 3).Delete(new(Enforcement))
	require.NoError(t, err)
	assert.True(t, AnyEnforced(ctx))
	require.NoError(t, DeleteEnforcement(ctx, 3))
	ResetCache()
	assert.False(t, AnyEnforced(ctx))
}

// TestCacheDiscardsLateStore: a count read before a commit and stored after the post-commit reset is dropped.
func TestCacheDiscardsLateStore(t *testing.T) {
	ResetCache()
	t.Cleanup(ResetCache)
	gen := cacheGeneration() // a request starts loading and reads the pre-commit count 0
	ResetCache()             // the enforcement write commits and resets
	storeCount(gen, 0)       // the late store of the old value
	assert.EqualValues(t, -1, enforcedCount.Load(), "the stale count is discarded")
	storeCount(cacheGeneration(), 1) // a load after the reset is kept
	assert.EqualValues(t, 1, enforcedCount.Load())
}

func TestActiveSession(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	now := int64(timeutil.TimeStampNow())
	require.NoError(t, UpsertSession(ctx, 2, 10, now+100))
	ok, err := ActiveSession(ctx, 2, []int64{10}, 0)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, _ = ActiveSession(ctx, 2, []int64{11}, 0) // other source
	assert.False(t, ok)
	ok, _ = ActiveSession(ctx, 2, []int64{10}, now+50) // created before after
	assert.False(t, ok)
	require.NoError(t, UpsertSession(ctx, 2, 10, now-1)) // expired
	ok, _ = ActiveSession(ctx, 2, []int64{10}, 0)
	assert.False(t, ok)
}

func TestAuthorizationUnique(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	ok, err := InsertAuthorization(ctx, &Authorization{OwnerID: 3, UserID: 2, Kind: KindToken, CredentialID: 1, CreatedBy: 2})
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = InsertAuthorization(ctx, &Authorization{OwnerID: 3, UserID: 2, Kind: KindToken, CredentialID: 1, CreatedBy: 2})
	require.NoError(t, err)
	assert.False(t, ok)
	has, _ := IsAuthorized(ctx, 3, KindToken, 1)
	assert.True(t, has)
	n, err := DeleteAuthorization(ctx, 3, KindToken, 1, 4) // the row of another user stays
	require.NoError(t, err)
	assert.Zero(t, n)
	n, _ = DeleteAuthorization(ctx, 3, KindToken, 1, 2)
	assert.EqualValues(t, 1, n)
}

func TestTakeRemoval(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, InsertRemoval(ctx, 3, 2, []int64{1, 2}, 1))
	r, err := TakeRemoval(ctx, 3, 2)
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Equal(t, []int64{1, 2}, r.Teams())
	r, err = TakeRemoval(ctx, 3, 2)
	require.NoError(t, err)
	assert.Nil(t, r)
}

func TestDeleteUserRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, UpsertSession(ctx, 5, 1, 1))
	_, err := InsertAuthorization(ctx, &Authorization{OwnerID: 3, UserID: 5, Kind: KindSSHKey, CredentialID: 1, CreatedBy: 5})
	require.NoError(t, err)
	require.NoError(t, InsertRemoval(ctx, 3, 5, nil, 1))
	n, err := DeleteUserRows(ctx, 5)
	require.NoError(t, err)
	assert.EqualValues(t, 3, n)
}
