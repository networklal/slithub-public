// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStates(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("issue_id = ?", 2).Delete(new(issues_model.Review))
	require.NoError(t, err)
	// user 4 holds an unsubmitted review on issue 2
	require.NoError(t, db.Insert(ctx, &issues_model.Review{Type: issues_model.ReviewTypePending, ReviewerID: 4, IssueID: 2}))
	issue := &issues_model.Issue{ID: 2}

	reviews := issues_model.ReviewList{
		{ID: 1, Type: issues_model.ReviewTypeRequest, ReviewerID: 4},
		{ID: 2, Type: issues_model.ReviewTypeRequest, ReviewerID: 5},
		{ID: 3, Type: issues_model.ReviewTypeComment, ReviewerID: 8},
		{ID: 4, Type: issues_model.ReviewTypeApprove, ReviewerID: 9, Official: true},
		{ID: 5, Type: issues_model.ReviewTypeApprove, ReviewerID: 10},
		{ID: 6, Type: issues_model.ReviewTypeApprove, ReviewerID: 12, Official: true, Stale: true},
		{ID: 7, Type: issues_model.ReviewTypeReject, ReviewerID: 13},
		{ID: 8, Type: issues_model.ReviewTypeRequest, ReviewerTeamID: 2},
	}
	got, err := States(ctx, issue, reviews)
	require.NoError(t, err)
	assert.Equal(t, map[int64]string{
		1: StateInProgress, 2: StateNotStarted, 3: StateInProgress, 4: StateApproved,
		5: StateApprovedUncounted, 6: StateApproved, 7: StateChangesRequested, 8: StateNotStarted,
	}, got)
}
