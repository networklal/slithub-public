// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issues_test // slithub: BR-CR-04-002

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeBlockedRequiresReviews(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	_, err := db.GetEngine(t.Context()).Where("issue_id = ?", pr.IssueID).Delete(new(issues_model.Review))
	require.NoError(t, err)
	review := &issues_model.Review{Type: issues_model.ReviewTypeReject, IssueID: pr.IssueID, ReviewerID: 4, Official: true}
	require.NoError(t, db.Insert(t.Context(), review))
	blocked := func(required int64, flag bool) bool {
		return issues_model.MergeBlockedByRejectedReview(t.Context(), &git_model.ProtectedBranch{RequiredApprovals: required, BlockOnRejectedReviews: flag}, pr)
	}
	set := func(col string) {
		_, err := db.GetEngine(t.Context()).ID(review.ID).Cols(col).Update(review)
		require.NoError(t, err)
	}

	assert.False(t, blocked(0, false), "no reviews required")
	assert.True(t, blocked(1, false), "one approval required")
	assert.True(t, blocked(0, true), "the flag")
	review.Dismissed = true
	set("dismissed")
	assert.False(t, blocked(1, false), "dismissed")
	review.Dismissed, review.Official = false, false
	set("dismissed")
	set("official")
	assert.False(t, blocked(1, false), "unofficial")
}
