// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouptransfer

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClaimOnce(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	j := &Job{OrgID: 3, DoerID: 2, NewParentID: 6, NewName: "x", OldPath: "org3", NewPath: "org6/x", Status: StatusQueued}
	require.NoError(t, Insert(ctx, j))
	a, err := ActiveFor(ctx, 3)
	require.NoError(t, err)
	require.NotNil(t, a)

	ok, err := Claim(ctx, j.ID)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = Claim(ctx, j.ID)
	require.NoError(t, err)
	assert.False(t, ok) // a second runner gets nothing

	n, err := FailStale(ctx, timeutil.TimeStampNow()+1)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	got, err := Get(ctx, j.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusFailed, got.Status)
	assert.Equal(t, "stale", got.Rule)

	ok, err = Requeue(ctx, j.ID, 1)
	require.NoError(t, err)
	assert.True(t, ok)
	got, _ = Get(ctx, j.ID)
	assert.Equal(t, StatusQueued, got.Status)
	assert.Empty(t, got.Rule)
	assert.Equal(t, int64(1), got.DoerID)

	n, err = ClearDoer(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	jobs, total, err := List(ctx, StatusQueued, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.Equal(t, int64(1), total)
	assert.Equal(t, int64(0), jobs[0].DoerID)
}

func TestLastFor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(Job))
	require.NoError(t, err)
	first := &Job{OrgID: 1, DoerID: 2, NewPath: "a/one", Status: StatusFailed}
	second := &Job{OrgID: 1, DoerID: 2, NewPath: "a/two", Status: StatusQueued}
	other := &Job{OrgID: 2, DoerID: 2, NewPath: "b/one", Status: StatusDone}
	for _, j := range []*Job{first, second, other} {
		require.NoError(t, Insert(ctx, j))
	}
	got, err := LastFor(ctx, 1)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, second.ID, got.ID)
	got, err = LastFor(ctx, 2)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, other.ID, got.ID)
	got, err = LastFor(ctx, 3)
	require.NoError(t, err)
	assert.Nil(t, got)
}
