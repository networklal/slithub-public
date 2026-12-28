// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package snippet

import (
	"testing"

	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFindings(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	add := func(snippet int64, commit, path string) *Finding {
		f := &Finding{SnippetID: snippet, CommitSHA: commit, Path: path, Pattern: "github_token"}
		require.NoError(t, InsertFinding(ctx, f))
		return f
	}
	first, second, third := add(1, "c1", "a"), add(1, "", ""), add(1, "c2", "b")
	add(2, "c1", "a")
	for _, c := range []struct {
		snippet               int64
		commit, path, pattern string
		want                  bool
	}{
		{1, "c1", "a", "github_token", true},
		{1, "", "", "github_token", true},
		{3, "c1", "a", "github_token", false},
		{1, "c9", "a", "github_token", false},
		{1, "c1", "z", "github_token", false},
		{1, "c1", "", "github_token", false},
		{1, "c1", "a", "gitlab_token", false},
	} {
		got, err := FindingExists(ctx, c.snippet, c.commit, c.path, c.pattern)
		require.NoError(t, err)
		assert.Equal(t, c.want, got, c)
	}
	list, total, err := ListFindings(ctx, 1, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)
	require.Len(t, list, 2)
	assert.Equal(t, []int64{third.ID, second.ID}, []int64{list[0].ID, list[1].ID}, "newest first")
	assert.Less(t, first.ID, second.ID)
}

func TestDeleteByOwnerRemovesFindings(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	mine, other := insert(t, 2, Internal), insert(t, 4, Private)
	other.ForkID = mine.ID
	for _, s := range []*Snippet{mine, other} {
		require.NoError(t, InsertFinding(ctx, &Finding{SnippetID: s.ID, Pattern: "github_token"}))
	}
	_, err := DeleteByOwner(ctx, 2)
	require.NoError(t, err)
	unittest.AssertNotExistsBean(t, &Finding{SnippetID: mine.ID})
	unittest.AssertExistsAndLoadBean(t, &Finding{SnippetID: other.ID})
}
