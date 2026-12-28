// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"testing"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSidebar(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo, pr := linesRepo(t)
	cands := users(t, 2, 5, 8)
	issue := &issues_model.Issue{ID: 2, IsPull: true, PullRequest: pr}
	reviews := issues_model.ReviewList{
		{ID: 1, Type: issues_model.ReviewTypeRequest, ReviewerID: 5},
		{ID: 2, Type: issues_model.ReviewTypeApprove, ReviewerID: 9},                  // does not count
		{ID: 3, Type: issues_model.ReviewTypeApprove, ReviewerID: 10, Official: true}, // counts
	}

	v, err := Sidebar(t.Context(), repo, issue, reviews, cands, true)
	require.NoError(t, err)
	assert.Equal(t, []int64{5, 2, 8}, v.Order, "suggested first in suggestion order, the rest as given")
	assert.Equal(t, map[int64]bool{5: true, 2: true}, v.Suggested)
	require.Len(t, v.Suggestions, 1, "user 5 already has a request")
	assert.Equal(t, int64(2), v.Suggestions[0].ID)
	assert.Equal(t, map[int64]bool{2: true}, v.Uncounted)
	assert.Equal(t, StateApprovedUncounted, v.States[2])

	v, err = Sidebar(t.Context(), repo, issue, reviews, cands, false)
	require.NoError(t, err)
	assert.Equal(t, []int64{2, 5, 8}, v.Order)
	assert.Empty(t, v.Suggested)
	assert.Empty(t, v.Suggestions)

	v, err = Sidebar(t.Context(), repo, nil, nil, cands, true)
	require.NoError(t, err)
	assert.Equal(t, []int64{2, 5, 8}, v.Order, "compare page of a new change request")
	assert.Empty(t, v.Suggestions)
	assert.Empty(t, v.States)
	assert.Empty(t, v.Uncounted)
}

// TestSidebarAuthorApproval (contract W18-CR04a D8): the poster's approval is uncounted while prevention is on.
func TestSidebarAuthorApproval(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	repo, pr := linesRepo(t)
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2}) // poster 1, repository 1
	issue.PullRequest = pr
	reviews := issues_model.ReviewList{
		{ID: 1, Type: issues_model.ReviewTypeApprove, ReviewerID: 1, Official: true},  // the poster's
		{ID: 2, Type: issues_model.ReviewTypeApprove, ReviewerID: 10, Official: true}, // another reviewer's
	}

	v, err := Sidebar(t.Context(), repo, issue, reviews, users(t, 2), false)
	require.NoError(t, err)
	assert.Equal(t, map[int64]bool{1: true}, v.Uncounted)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyApprovalsPreventAuthor, Value: false}})
	v, err = Sidebar(t.Context(), repo, issue, reviews, users(t, 2), false)
	require.NoError(t, err)
	assert.Empty(t, v.Uncounted)
}
