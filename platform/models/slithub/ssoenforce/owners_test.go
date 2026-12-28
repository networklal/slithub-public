// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce_test

import (
	"testing"

	"gitea.dev/models/db"
	_ "gitea.dev/models/repo" // register the repository table
	"gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRepoOwnersChunks (BR-ORG-04-018, X18b Y-4): owners are read in chunks of at most ownerQueryChunk IDs and every
// owner is returned; a repository that does not exist is absent; an empty list is an empty map.
func TestRepoOwnersChunks(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(ssoenforce.SetOwnerQueryChunk(2))
	var reads [][]int64
	t.Cleanup(ssoenforce.SetOwnerChunkHook(func(ids []int64) { reads = append(reads, ids) }))
	ids := []int64{1, 2, 3, 4, 5, 999999}
	got, err := ssoenforce.RepoOwners(t.Context(), ids)
	require.NoError(t, err)
	require.Len(t, got, 5)
	for _, id := range ids[:5] {
		var ownerID int64
		has, err := db.GetEngine(t.Context()).Table("repository").Where("id = ?", id).Cols("owner_id").Get(&ownerID)
		require.NoError(t, err)
		require.True(t, has, "repository %d", id)
		assert.Equal(t, ownerID, got[id], "repository %d", id)
	}
	assert.NotContains(t, got, int64(999999))
	require.Len(t, reads, 3, "6 IDs at chunk 2 are 3 statements")
	for _, r := range reads {
		assert.LessOrEqual(t, len(r), 2)
	}
	reads = nil
	got, err = ssoenforce.RepoOwners(t.Context(), nil)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Empty(t, reads, "an empty list runs no statement")
}
