// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewcomment_test

import (
	"testing"

	"gitea.dev/models/db"
	_ "gitea.dev/models/issues"                // the comment table
	. "gitea.dev/models/slithub/reviewcomment" // nolint:revive
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func row(t *testing.T, id int64) *ReviewComment {
	r, err := Get(t.Context(), id)
	require.NoError(t, err)
	require.NotNil(t, r)
	return r
}

func TestByComments(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, Upsert(t.Context(), &ReviewComment{CommentID: 9001, RepoID: 1, AnchorSHA: "a"}))
	got, err := ByComments(t.Context(), []int64{9001, 9002})
	require.NoError(t, err)
	assert.Len(t, got, 1)
	assert.Equal(t, "a", got[9001].AnchorSHA)
}

func TestUpsertAndMoveLine(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Upsert(ctx, &ReviewComment{CommentID: 4, RepoID: 1, AnchorSHA: "a", LineStart: 3}))
	require.NoError(t, Upsert(ctx, &ReviewComment{CommentID: 4, RepoID: 1, AnchorSHA: "b"}))
	assert.Zero(t, row(t, 4).LineStart)

	ok, err := Claim(ctx, 4, "x", "c")
	require.NoError(t, err)
	assert.False(t, ok, "another anchor")
	ok, err = Claim(ctx, 4, "b", "c")
	require.NoError(t, err)
	assert.True(t, ok)

	require.NoError(t, MoveLine(ctx, 4, 12, 10, "d"))
	assert.EqualValues(t, 10, row(t, 4).LineStart)
	assert.Equal(t, "d", row(t, 4).AnchorSHA)
	var line int64
	_, err = db.GetEngine(ctx).SQL("SELECT line FROM `comment` WHERE id=4").Get(&line)
	require.NoError(t, err)
	assert.EqualValues(t, 12, line)
}

func TestSetResolved(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, SetResolved(t.Context(), 9003, 1, true))
	assert.NotZero(t, row(t, 9003).ResolvedUnix)
	assert.Empty(t, row(t, 9003).AnchorSHA)
	require.NoError(t, SetResolved(t.Context(), 9003, 1, false))
	assert.Zero(t, row(t, 9003).ResolvedUnix)
}

func TestSetRejected(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, SetRejected(t.Context(), 9004, 1, 2, true))
	assert.EqualValues(t, 2, row(t, 9004).RejectedBy)
	require.NoError(t, SetRejected(t.Context(), 9004, 1, 2, false))
	assert.Zero(t, row(t, 9004).RejectedBy)
	assert.Zero(t, row(t, 9004).RejectedUnix)
}

func TestDeleteRepoRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Upsert(ctx, &ReviewComment{CommentID: 9005, RepoID: 9101}))
	require.NoError(t, Upsert(ctx, &ReviewComment{CommentID: 9006, RepoID: 9102}))
	require.NoError(t, DeleteRepoRows(ctx, 9101))
	got, err := ByComments(ctx, []int64{9005, 9006})
	require.NoError(t, err)
	assert.Len(t, got, 1)
	assert.Contains(t, got, int64(9006))
}

func TestEraseRejecterKeepsRejected(t *testing.T) { // R12, W18-CR04b
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, SetRejected(ctx, 4, 1, 2, true))
	n, err := ForgetRejecter(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.EqualValues(t, -1, row(t, 4).RejectedBy, "the ghost account, not 0: the suggestion stays rejected")
}
