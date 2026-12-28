// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scanfinding

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestFindings(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Insert(ctx, []*Finding{
		{RepoID: 1, CommitSHA: "a", Tool: "x", RuleID: "r", Level: "note", Path: "one", Description: "long"},
		{RepoID: 1, CommitSHA: "a", Tool: "y", RuleID: "r", Level: "note", Path: "two"},
		{RepoID: 2, CommitSHA: "a", Tool: "x", RuleID: "r", Level: "note", Path: "one"},
	}))
	counts, err := CountByTool(ctx, 1, "a")
	require.NoError(t, err)
	assert.Equal(t, map[string]int64{"x": 1, "y": 1}, counts)

	found, err := FindByPaths(ctx, 1, "a", []string{"one"})
	require.NoError(t, err)
	require.Len(t, found, 1)
	assert.Empty(t, found[0].Description)

	page, err := Find(ctx, 1, "a", db.ListOptions{Page: 2, PageSize: 1})
	require.NoError(t, err)
	require.Len(t, page, 1)
	assert.Equal(t, "two", page[0].Path)
	full, err := Get(ctx, 1, "a", found[0].ID)
	require.NoError(t, err)
	assert.Equal(t, "long", full.Description)
	_, err = Get(ctx, 2, "a", found[0].ID)
	assert.ErrorIs(t, err, util.ErrNotExist)

	require.NoError(t, DeleteTools(ctx, 1, "a", []string{"x"}))
	n, err := Count(ctx, 1, "a")
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	require.NoError(t, DeleteRepoRows(ctx, 1))
	n, err = Count(ctx, 1, "a")
	require.NoError(t, err)
	assert.Zero(t, n)
	n, err = Count(ctx, 2, "a")
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}

func TestInsertAboveOneBatch(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	list := make([]*Finding, db.MaxBatchInsertSize(new(Finding))+1)
	for i := range list {
		list[i] = &Finding{RepoID: 3, CommitSHA: "b", Tool: "x", RuleID: "r", Level: "note", Path: "one"}
	}
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error { return Insert(ctx, list) }))
	n, err := Count(t.Context(), 3, "b")
	require.NoError(t, err)
	assert.EqualValues(t, len(list), n)
}
