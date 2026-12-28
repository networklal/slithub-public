// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test // slithub: BR-GOV-02-008

import (
	"fmt"
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	project_model "gitea.dev/models/project"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDelegatedBoards: a delegated request sees and moves only the cards that the member and the service account may
// both read, on the board of an organisation and of a repository. Issue 6 and change request 12 are of org3/repo3.
func TestDelegatedBoards(t *testing.T) {
	prepareDelegation(t)
	ctx := t.Context()
	r := apiv1.Routes()
	sa := delegateFor(t, r, "user2")
	own := "token " + newToken(t, 2, auth_model.AccessTokenScopeAll)

	// user 5 changes the boards of org3/repo3 and reads its issues, not its change requests
	_, err := db.GetEngine(ctx).Exec("UPDATE team SET authorize = 0 WHERE id = 2")
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("team_id = 2").Delete(new(organization.TeamUnit))
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: 3, TeamID: 2, UID: 5}))
	require.NoError(t, db.Insert(ctx, &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: unit.TypeProjects, AccessMode: perm.AccessModeWrite}))
	require.NoError(t, db.Insert(ctx, &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: unit.TypeIssues, AccessMode: perm.AccessModeRead}))

	board := &project_model.Project{Title: "boards", OwnerID: 3, Type: project_model.TypeOrganization}
	require.NoError(t, db.Insert(ctx, board))
	column := &project_model.Column{ProjectID: board.ID, Title: "boards", Default: true}
	require.NoError(t, db.Insert(ctx, column))
	second := &project_model.Column{ProjectID: 2, Title: "second"}
	require.NoError(t, db.Insert(ctx, second))
	for _, id := range []int64{6, 12} {
		require.NoError(t, db.Insert(ctx, &project_model.ProjectIssue{ProjectID: board.ID, IssueID: id, ProjectColumnID: column.ID}))
		require.NoError(t, db.Insert(ctx, &project_model.ProjectIssue{ProjectID: 2, IssueID: id, ProjectColumnID: 5}))
	}

	check := func(arm, auth, sudo string, want []int64, paths ...string) {
		for _, path := range paths {
			resp := sudoCall(t, r, auth, sudo, http.MethodGet, path, "", false)
			require.Equal(t, http.StatusOK, resp.Code, arm+" "+path+" "+resp.Body.String())
			var project api.Project
			require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &project))
			assert.EqualValues(t, len(want), project.NumOpenIssues+project.NumClosedIssues, arm+" "+path)

			columnID := column.ID
			if project.ID == 2 {
				columnID = 5
			}
			resp = sudoCall(t, r, auth, sudo, http.MethodGet, fmt.Sprintf("%s/columns/%d/issues", path, columnID), "", false)
			require.Equal(t, http.StatusOK, resp.Code, arm+" "+path+" "+resp.Body.String())
			var issues []*api.Issue
			require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &issues))
			ids := make([]int64, 0, len(issues))
			for _, issue := range issues {
				ids = append(ids, issue.ID)
			}
			assert.ElementsMatch(t, want, ids, arm+" "+path)
			assert.Equal(t, fmt.Sprint(len(want)), resp.Header().Get("X-Total-Count"), arm+" "+path)
		}
	}
	orgBoard, repoBoard := fmt.Sprintf("/orgs/org3/projects/%d", board.ID), "/repos/org3/repo3/projects/2"
	move := func(auth, sudo string, issueID int64) int {
		return sudoCall(t, r, auth, sudo, http.MethodPost, fmt.Sprintf("%s/issues/%d/move", repoBoard, issueID), fmt.Sprintf(`{"column_id":%d}`, second.ID), false).Code
	}

	check("the account reads issues only", sa, "user2", []int64{6}, orgBoard, repoBoard)
	check("not delegated", own, "", []int64{6, 12}, orgBoard, repoBoard)
	publicOnly := "token " + newToken(t, 5, auth_model.AccessTokenScopePublicOnly+","+auth_model.AccessTokenScopeAll)
	check("public-only token", publicOnly, "user2", nil, orgBoard)
	assert.Equal(t, http.StatusNotFound, move(sa, "user2", 12))
	unittest.AssertExistsAndLoadBean(t, &project_model.ProjectIssue{ProjectID: 2, IssueID: 12, ProjectColumnID: 5})

	require.NoError(t, db.Insert(ctx, &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: unit.TypePullRequests, AccessMode: perm.AccessModeRead}))
	check("the account reads both", sa, "user2", []int64{6, 12}, orgBoard, repoBoard)
	assert.Equal(t, http.StatusNoContent, move(sa, "user2", 12))
	assert.Equal(t, http.StatusNoContent, move(own, "", 6))
}
