// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"slices"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

// reset clears the reviews of the fixture change requests used here (issues 2, 3 and 11 of repo 1, 12 of repo 3).
func reset(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).In("issue_id", []int64{2, 3, 11, 12}).Delete(new(issues_model.Review))
	require.NoError(t, err)
}

func add(t *testing.T, issueID, userID, teamID int64, typ issues_model.ReviewType) {
	require.NoError(t, db.Insert(t.Context(), &issues_model.Review{Type: typ, ReviewerID: userID, ReviewerTeamID: teamID, IssueID: issueID}))
}

func sorted(ids []int64) []int64 {
	slices.Sort(ids)
	return ids
}

func TestTeamRequestedIssueIDs(t *testing.T) {
	reset(t)
	add(t, 2, 0, 1, issues_model.ReviewTypeRequest)
	add(t, 3, 0, 1, issues_model.ReviewTypeRequest)
	add(t, 3, 0, 1, issues_model.ReviewTypeApprove) // a later team decision ends the request
	add(t, 12, 0, 1, issues_model.ReviewTypeRequest)

	ids, err := TeamRequestedIssueIDs(t.Context(), 1, 1)
	require.NoError(t, err)
	assert.Equal(t, []int64{2}, ids)
	ids, err = TeamRequestedIssueIDs(t.Context(), 3, 1)
	require.NoError(t, err)
	assert.Equal(t, []int64{12}, ids)
	ids, err = TeamRequestedIssueIDs(t.Context(), 1, 2)
	require.NoError(t, err)
	assert.Empty(t, ids)
}

func TestUserRequestedIssueIDs(t *testing.T) {
	reset(t)
	add(t, 2, 2, 0, issues_model.ReviewTypeRequest)  // user 2 directly
	add(t, 3, 0, 2, issues_model.ReviewTypeRequest)  // team 2, user 2 is a member
	add(t, 11, 1, 0, issues_model.ReviewTypeRequest) // user 1 on a change request user 1 wrote

	ids, err := UserRequestedIssueIDs(t.Context(), 1, 2, true)
	require.NoError(t, err)
	assert.Equal(t, []int64{2, 3}, sorted(ids))
	ids, err = UserRequestedIssueIDs(t.Context(), 1, 2, false)
	require.NoError(t, err)
	assert.Equal(t, []int64{2}, ids)
	ids, err = UserRequestedIssueIDs(t.Context(), 1, 1, true)
	require.NoError(t, err)
	assert.Empty(t, ids)

	add(t, 2, 2, 0, issues_model.ReviewTypeApprove)
	ids, err = UserRequestedIssueIDs(t.Context(), 1, 2, false)
	require.NoError(t, err)
	assert.Empty(t, ids)
}

// TestRequestedCond: the conditions select the IDs of the per-repository queries for repository 1.
func TestRequestedCond(t *testing.T) {
	reset(t)
	add(t, 2, 2, 0, issues_model.ReviewTypeRequest)
	add(t, 3, 0, 2, issues_model.ReviewTypeRequest)
	add(t, 11, 1, 0, issues_model.ReviewTypeRequest)
	add(t, 12, 0, 1, issues_model.ReviewTypeRequest) // repository 3

	in := func(cond builder.Cond) []int64 {
		ids := []int64{}
		require.NoError(t, db.GetEngine(t.Context()).Table("issue").Cols("id").Where(cond.And(builder.Eq{"issue.repo_id": 1})).Find(&ids))
		return sorted(ids)
	}
	for _, withTeams := range []bool{true, false} {
		want, err := UserRequestedIssueIDs(t.Context(), 1, 2, withTeams)
		require.NoError(t, err)
		assert.Equal(t, sorted(want), in(UserRequestedCond(2, withTeams)))
	}
	assert.Empty(t, in(UserRequestedCond(1, true)))
	assert.Equal(t, []int64{3}, in(TeamRequestedCond(2)))
	assert.Empty(t, in(TeamRequestedCond(1)))
}
