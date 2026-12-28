// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issue // slithub: BR-COLLAB-02-001

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	slithub_approval_model "gitea.dev/models/slithub/approval"
	slithub_conversation_model "gitea.dev/models/slithub/conversation"
	slithub_mergequeue_model "gitea.dev/models/slithub/mergequeue"
	slithub_rebasenote_model "gitea.dev/models/slithub/rebasenote"
	slithub_reviewcomment_model "gitea.dev/models/slithub/reviewcomment"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeleteIssueSideRows: a deleted issue takes its side rows; the merge queue entry stays for the queue to end.
func TestDeleteIssueSideRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	a := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2})
	const b = int64(3)
	comments := map[int64]int64{}
	for _, id := range []int64{a.ID, b} {
		c := &issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: id, PosterID: 2}
		require.NoError(t, db.Insert(t.Context(), c))
		comments[id] = c.ID
		for _, bean := range []any{
			&slithub_approval_model.MergeOverride{IssueID: id, RepoID: 1, DoerID: 2, Reasons: "approvals"},
			&slithub_rebasenote_model.Note{IssueID: id, RepoID: 1, CommitID: "a", BaseBranch: "main"},
			&slithub_conversation_model.CommentThread{CommentID: c.ID, RootID: c.ID, IssueID: id, RepoID: 1},
			&slithub_reviewcomment_model.ReviewComment{CommentID: c.ID, RepoID: 1},
		} {
			require.NoError(t, db.Insert(t.Context(), bean))
		}
	}
	entry := &slithub_mergequeue_model.Entry{RepoID: 1, BaseBranch: "master", PullID: 1, DoerID: 2, HeadCommitID: "a"}
	require.NoError(t, db.Insert(t.Context(), entry))

	_, err := deleteIssue(t.Context(), a)
	require.NoError(t, err)
	for id, want := range map[int64]int{a.ID: 0, b: 1} {
		unittest.AssertCount(t, &slithub_approval_model.MergeOverride{IssueID: id}, want)
		unittest.AssertCount(t, &slithub_rebasenote_model.Note{IssueID: id}, want)
		unittest.AssertCount(t, &slithub_conversation_model.CommentThread{IssueID: id}, want)
		unittest.AssertCount(t, &slithub_reviewcomment_model.ReviewComment{CommentID: comments[id]}, want)
	}
	n, err := db.GetEngine(t.Context()).ID(entry.ID).Count(new(slithub_mergequeue_model.Entry))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}
