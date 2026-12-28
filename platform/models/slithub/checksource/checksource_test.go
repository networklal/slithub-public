// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package checksource

import (
	"testing"

	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeleteRepoRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Replace(ctx, 9001, 1, map[string]int64{"ci/a": 2, "ci/b": -2}))
	require.NoError(t, Replace(ctx, 9002, 2, map[string]int64{"ci/a": 2}))
	rows, err := ListByRule(ctx, 1)
	require.NoError(t, err)
	assert.Len(t, rows, 2)

	require.NoError(t, DeleteNotIn(ctx, 1, []string{"ci/a"}))
	rows, err = ListByRule(ctx, 1)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "ci/a", rows[0].Context)

	require.NoError(t, DeleteRepoRows(ctx, 9001))
	rows, err = ListByRule(ctx, 1)
	require.NoError(t, err)
	assert.Empty(t, rows)
	rows, err = ListByRule(ctx, 2)
	require.NoError(t, err)
	assert.Len(t, rows, 1, "another repository keeps its pins")
	require.NoError(t, DeleteByRule(ctx, 2))
}
