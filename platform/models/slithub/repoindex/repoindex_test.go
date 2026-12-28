// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repoindex_test

import (
	"testing"

	_ "gitea.dev/models"
	slithub_repoindex_model "gitea.dev/models/slithub/repoindex"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestUpsertAndDelete(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, slithub_repoindex_model.Upsert(ctx, 1, "a", "one"))
	require.NoError(t, slithub_repoindex_model.Upsert(ctx, 1, "b", ""))
	row, has, err := slithub_repoindex_model.Get(ctx, 1)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, "b", row.CommitID)
	assert.Empty(t, row.Content, "a removed README stores an empty text")
	require.NoError(t, slithub_repoindex_model.DeleteRepoRows(ctx, 1))
	_, has, err = slithub_repoindex_model.Get(ctx, 1)
	require.NoError(t, err)
	assert.False(t, has)
}
