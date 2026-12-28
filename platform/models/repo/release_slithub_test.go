// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-REPO-03-004 Rule 3: two tags that differ only by case are two tags.
func TestTagNamesAreCaseSensitive(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, db.Insert(t.Context(), &Release{RepoID: 1, TagName: "cs1", LowerTagName: "cs1", IsTag: true}))

	exist, err := IsReleaseExist(t.Context(), 1, "CS1")
	require.NoError(t, err)
	assert.False(t, exist)
	_, err = GetRelease(t.Context(), 1, "CS1")
	assert.True(t, IsErrReleaseNotExist(err))

	require.NoError(t, db.Insert(t.Context(), &Release{RepoID: 1, TagName: "CS1", LowerTagName: "cs1", IsTag: true}))
	rel, err := GetRelease(t.Context(), 1, "CS1")
	require.NoError(t, err)
	assert.Equal(t, "CS1", rel.TagName)

	require.NoError(t, PushUpdateDeleteTags(t.Context(), &Repository{ID: 1}, []string{"CS1"}))
	exist, err = IsReleaseExist(t.Context(), 1, "cs1")
	require.NoError(t, err)
	assert.True(t, exist, "deleting CS1 must keep cs1")
	exist, err = IsReleaseExist(t.Context(), 1, "CS1")
	require.NoError(t, err)
	assert.False(t, exist)
}
