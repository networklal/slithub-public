// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slithub: BR-REPO-02-053
func TestCodeCommentsOnCommit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	add := func(content string, issueID, reviewID int64, commit string) *issues_model.Comment {
		c := &issues_model.Comment{Type: issues_model.CommentTypeCode, PosterID: 1, IssueID: issueID, ReviewID: reviewID, CommitSHA: commit, Content: content, TreePath: "a.txt", Line: 1}
		require.NoError(t, db.Insert(ctx, c))
		return c
	}
	// issue 2 and 3 are change requests of repository 1; review 1 is submitted (type 1), review 4 is pending (type 0)
	first := add("submitted", 2, 1, sha)
	noReview := add("without review", 3, 0, sha)
	add("pending", 2, 4, sha)
	add("other commit", 2, 1, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	add("other repository", 8, 0, sha) // issue 8 is a change request of repository 10
	add("not a change request", 1, 0, sha)

	got, err := CodeCommentsOnCommit(ctx, 1, sha)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, []int64{first.ID, noReview.ID}, []int64{got[0].ID, got[1].ID}, "oldest first, ties by ID")

	got, err = CodeCommentsOnCommit(ctx, 1, "cccccccccccccccccccccccccccccccccccccccc")
	require.NoError(t, err)
	assert.Empty(t, got)
}
