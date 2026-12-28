// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullversion

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func add(t *testing.T, pullID, repoID int64, head, mb string) *Version {
	v := &Version{PullID: pullID, RepoID: repoID, HeadSHA: head, MergeBaseSHA: mb}
	require.NoError(t, Insert(t.Context(), v))
	return v
}

func TestInsertNumbersAndUnique(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	assert.Equal(t, 1, add(t, 9001, 1, "h1", "m1").Version)
	assert.Equal(t, 2, add(t, 9001, 1, "h2", "m1").Version)
	assert.Equal(t, 1, add(t, 9002, 1, "h1", "m1").Version, "numbers are per request")
	latest, err := Latest(ctx, 9001)
	require.NoError(t, err)
	assert.Equal(t, "h2", latest.HeadSHA)
	_, err = db.GetEngine(ctx).Insert(&Version{PullID: 9001, RepoID: 1, Version: 2, HeadSHA: "x", MergeBaseSHA: "y"})
	assert.Error(t, err, "a duplicate (pull_id, version) is refused")
	got, err := GetByVersion(ctx, 9001, 1)
	require.NoError(t, err)
	assert.Equal(t, "h1", got.HeadSHA)
	got, err = GetByVersion(ctx, 9001, 5)
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestListByHeadAscending(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	add(t, 9003, 1, "h", "m1")
	add(t, 9003, 1, "other", "m1")
	add(t, 9003, 1, "h", "m2")
	list, err := ListByHead(ctx, 9003, "h")
	require.NoError(t, err)
	require.Len(t, list, 2)
	assert.Equal(t, []int{1, 3}, []int{list[0].Version, list[1].Version})
	all, err := List(ctx, 9003)
	require.NoError(t, err)
	assert.Len(t, all, 3)
}

func TestIsRecorded(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	add(t, 9004, 1, "head", "base")
	for _, c := range []struct {
		pull  int64
		sha   string
		mb    bool
		found bool
	}{
		{9004, "head", false, true}, {9004, "head", true, true}, {9004, "base", false, false}, {9004, "base", true, true},
		{9004, "other", true, false}, {9005, "head", true, false},
	} {
		ok, err := IsRecorded(ctx, c.pull, c.sha, c.mb)
		require.NoError(t, err)
		assert.Equal(t, c.found, ok, "%+v", c)
	}
}

func TestDeleteByPullAndRepo(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	add(t, 9006, 70, "a", "b")
	add(t, 9007, 70, "a", "b")
	add(t, 9008, 71, "a", "b")
	require.NoError(t, DeleteByPull(ctx, 9006))
	l, _ := List(ctx, 9006)
	assert.Empty(t, l)
	require.NoError(t, DeleteRepoRows(ctx, 70))
	l, _ = List(ctx, 9007)
	assert.Empty(t, l)
	l, _ = List(ctx, 9008)
	assert.Len(t, l, 1, "another repository keeps its rows")
}
