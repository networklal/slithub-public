// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repodeletion_test

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	// repo 1 is user2/repo1, repo 3 is org3/repo3, repo 4 is user5/repo4 (fixtures)
	require.NoError(t, repodeletion.Insert(ctx, &repodeletion.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 10, DueUnix: 300}))
	require.NoError(t, repodeletion.Insert(ctx, &repodeletion.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: 10, DueUnix: 100}))
	require.NoError(t, repodeletion.Insert(ctx, &repodeletion.RepoDeletion{RepoID: 4, DeletedBy: 5, DeletedUnix: 10, DueUnix: 200}))
	assert.Error(t, repodeletion.Insert(ctx, &repodeletion.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 11, DueUnix: 1}))

	d, has, err := repodeletion.Get(ctx, 3)
	require.NoError(t, err)
	require.True(t, has)
	assert.EqualValues(t, 100, d.DueUnix)
	pending, err := repodeletion.IsPending(ctx, 2)
	require.NoError(t, err)
	assert.False(t, pending)

	due, err := repodeletion.Due(ctx, 250)
	require.NoError(t, err)
	require.Len(t, due, 2)
	assert.Equal(t, []int64{3, 4}, []int64{due[0].RepoID, due[1].RepoID})

	rows, total, err := repodeletion.List(ctx, []int64{3}, "", db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.EqualValues(t, 3, rows[0].RepoID)
	rows, total, err = repodeletion.List(ctx, nil, "repo1", db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.EqualValues(t, 1, rows[0].RepoID)
	_, total, err = repodeletion.List(ctx, nil, "o'; DROP TABLE repository; --", db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 0, total)

	n, err := repodeletion.ClearDeleter(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	n, err = repodeletion.ClearDeleter(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 0, n)
	d, _, err = repodeletion.Get(ctx, 4)
	require.NoError(t, err)
	assert.EqualValues(t, 5, d.DeletedBy)

	require.NoError(t, repodeletion.Delete(ctx, 3))
	_, has, err = repodeletion.Get(ctx, 3)
	require.NoError(t, err)
	assert.False(t, has)
}
