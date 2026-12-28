// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package convert // slithub: BR-COLLAB-02-001

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/slithub/reviewcomment"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestToPullReviewCommentRange(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, r := range []*reviewcomment.ReviewComment{
		{CommentID: 9001, RepoID: 1, LineStart: 2},  // a range root
		{CommentID: 9002, RepoID: 1},                // a single-line root
		{CommentID: 9003, RepoID: 1, RootID: 9001},  // a reply on the range
		{CommentID: 9004, RepoID: 1, RootID: 9002},  // a reply on a single line
		{CommentID: 9005, RepoID: 1, RootID: 99999}, // a reply whose root row is gone
	} {
		require.NoError(t, db.Insert(t.Context(), r))
	}
	for _, c := range []struct {
		id, line   int64
		start, end int
	}{
		{9001, 4, 2, 4},
		{9002, 5, 5, 5},
		{9003, 4, 2, 4},
		{9004, 5, 5, 5},
		{9005, 6, 6, 6},
		{9006, 7, 7, 7}, // no row
		{9006, -3, 3, 3},
		{9001, 0, 0, 0}, // a file comment
	} {
		start, end := slithubRange(t.Context(), &issues_model.Comment{ID: c.id, Line: c.line})
		assert.Equal(t, [2]int{c.start, c.end}, [2]int{start, end}, "comment %d line %d", c.id, c.line)
	}
	// the loaded row wins over a query
	start, _ := slithubRange(t.Context(), &issues_model.Comment{ID: 9001, Line: 4, Slithub: &reviewcomment.ReviewComment{LineStart: 3}})
	assert.Equal(t, 3, start)

	data, err := json.Marshal(&api.PullReviewComment{})
	require.NoError(t, err)
	assert.Contains(t, string(data), `"start_line":0`)
	assert.Contains(t, string(data), `"end_line":0`)
}
