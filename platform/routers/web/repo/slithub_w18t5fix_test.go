// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	"net/http"
	"strconv"
	"testing"

	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUpdateIssueAssigneeNeedsWriteOnItsUnit: user 4 is in team 2 of repository 3; issue 6 is an issue, 12 a change request (BR-CR-01-011).
func TestUpdateIssueAssigneeNeedsWriteOnItsUnit(t *testing.T) {
	unittest.PrepareTestEnv(t)
	setUnits := func(pulls int) {
		_, err := unittest.GetXORMEngine().Exec("UPDATE team_unit SET access_mode = ? WHERE team_id = 2 AND type = 3", pulls)
		require.NoError(t, err)
	}
	// post sends the sidebar request as user 4 and returns the status and the assignees afterwards.
	post := func(issueID int64, action string, pullsWrite bool) (int, []int64) {
		ctx, _ := contexttest.MockContext(t, "org3/repo3/issues/assignee?issue_ids="+strconv.FormatInt(issueID, 10)+"&id=2&action="+action)
		contexttest.LoadUser(t, ctx, 4)
		contexttest.LoadRepo(t, ctx, 3)
		perm, err := access_model.GetDoerRepoPermission(t.Context(), ctx.Repo.Repository, ctx.Doer)
		require.NoError(t, err)
		require.True(t, perm.CanWriteIssuesOrPulls(false))
		require.Equal(t, pullsWrite, perm.CanWriteIssuesOrPulls(true))
		ctx.Repo.Permission = perm
		UpdateIssueAssignee(ctx)
		ids, err := issues_model.GetAssigneeIDsByIssue(t.Context(), issueID)
		require.NoError(t, err)
		return ctx.Resp.WrittenStatus(), ids
	}

	// the team's own mode is a floor for every unit: lower it, so that the unit rows decide
	_, err := unittest.GetXORMEngine().Exec("UPDATE team SET authorize = 1 WHERE id = 2")
	require.NoError(t, err)
	setUnits(1) // read
	_, err = unittest.GetXORMEngine().Insert(&issues_model.IssueAssignees{IssueID: 12, AssigneeID: 4})
	require.NoError(t, err)

	for _, action := range []string{"", "clear"} {
		status, ids := post(12, action, false)
		assert.Equal(t, http.StatusNotFound, status, "action %q", action)
		assert.Equal(t, []int64{4}, ids, "action %q", action)
	}

	status, ids := post(6, "clear", false)
	assert.Equal(t, http.StatusOK, status)
	assert.Empty(t, ids)

	setUnits(2) // write
	status, ids = post(12, "", true)
	assert.Equal(t, http.StatusOK, status)
	assert.ElementsMatch(t, []int64{4, 2}, ids)
}
