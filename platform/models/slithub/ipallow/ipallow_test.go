// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ipallow

import (
	"testing"

	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUniquePerOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Insert(ctx, &Entry{OwnerID: 3, CIDR: "192.0.2.0/24", CreatedBy: 1}))
	assert.Error(t, Insert(ctx, &Entry{OwnerID: 3, CIDR: "192.0.2.0/24", CreatedBy: 1}), "the same range twice in one list")
	require.NoError(t, Insert(ctx, &Entry{OwnerID: 0, CIDR: "192.0.2.0/24", CreatedBy: 1}), "another list may hold it")
	got, err := ListOwners(ctx, []int64{0, 3, 99})
	require.NoError(t, err)
	assert.Len(t, got[0], 1)
	assert.Len(t, got[3], 1)
	assert.NotContains(t, got, int64(99))
	n, err := Count(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
}

func TestDeleteOtherOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	e := &Entry{OwnerID: 3, CIDR: "198.51.100.0/24", Description: "office", CreatedBy: 1}
	require.NoError(t, Insert(ctx, e))
	got, err := Delete(ctx, 6, e.ID)
	require.NoError(t, err)
	assert.Nil(t, got, "a row of another owner is not deleted")
	got, err = Delete(ctx, 3, e.ID)
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, "office", got.Description)
	list, err := List(ctx, 3)
	require.NoError(t, err)
	assert.Empty(t, list)
}
