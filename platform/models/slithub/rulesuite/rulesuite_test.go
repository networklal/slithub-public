// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package rulesuite

import (
	"testing"

	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeleteRepoRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	for _, repo := range []int64{9101, 9102} {
		for i := 0; i < 3; i++ {
			require.NoError(t, Insert(ctx, &Suite{RepoID: repo, RuleKind: KindBranch, RuleName: "main", Ref: "refs/heads/main", Result: ResultPass}))
		}
	}
	require.NoError(t, KeepNewest(ctx, 9101, 2))
	rows, total, err := Find(ctx, &Options{RepoID: 9101}, 1, 50)
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	assert.Len(t, rows, 2)

	require.NoError(t, DeleteRepoRows(ctx, 9101))
	_, total, err = Find(ctx, &Options{RepoID: 9101}, 1, 50)
	require.NoError(t, err)
	assert.EqualValues(t, 0, total)
	_, total, err = Find(ctx, &Options{RepoID: 9102}, 1, 50)
	require.NoError(t, err)
	assert.EqualValues(t, 3, total, "another repository keeps its rows")
	require.NoError(t, DeleteRepoRows(ctx, 9102))
}
