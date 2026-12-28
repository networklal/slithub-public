// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package shared // slithub: BR-IAM-04-001

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	project_model "gitea.dev/models/project"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// teamUnits leaves team 2 (user 4, org3/repo3) with read on exactly these units.
func teamUnits(t *testing.T, units ...unit.Type) {
	e := db.GetEngine(t.Context())
	_, err := e.Exec("UPDATE team SET authorize = 0 WHERE id = 2")
	require.NoError(t, err)
	_, err = e.Where("team_id = 2").Delete(new(organization.TeamUnit))
	require.NoError(t, err)
	for _, u := range units {
		require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: u, AccessMode: perm.AccessModeRead}))
	}
}

func addCards(t *testing.T, projectID, columnID int64, issueIDs ...int64) {
	for _, id := range issueIDs {
		require.NoError(t, db.Insert(t.Context(), &project_model.ProjectIssue{ProjectID: projectID, IssueID: id, ProjectColumnID: columnID}))
	}
}

// boardCtx is a call of doer on a board of repo3 (repoID 3), of the organisation ownerID, or of the doer (both 0).
func boardCtx(t *testing.T, doerID, repoID, ownerID, projectID, columnID, issueID int64) (*context.APIContext, *httptest.ResponseRecorder) {
	ctx, resp := contexttest.MockAPIContext(t, "projects")
	contexttest.LoadUser(t, ctx, doerID)
	if repoID != 0 {
		ctx.Repo.Repository = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	}
	if ownerID != 0 {
		ctx.ContextUser = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: ownerID})
	}
	ctx.SetPathParam("id", strconv.FormatInt(projectID, 10))
	ctx.SetPathParam("column_id", strconv.FormatInt(columnID, 10))
	ctx.SetPathParam("issue_id", strconv.FormatInt(issueID, 10))
	return ctx, resp
}

func listed(t *testing.T, ctx *context.APIContext, resp *httptest.ResponseRecorder) (ids []int64) {
	ListProjectColumnIssues(ctx)
	require.Equal(t, http.StatusOK, resp.Code)
	var issues []*api.Issue
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &issues))
	for _, issue := range issues {
		ids = append(ids, issue.ID)
	}
	assert.Equal(t, strconv.Itoa(len(ids)), resp.Header().Get("X-Total-Count"))
	return ids
}

func TestProjectColumnIssuesNeedTheUnitOfTheItem(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	teamUnits(t, unit.TypeProjects, unit.TypeIssues)
	addCards(t, 2, 5, 6, 12)
	board := &project_model.Project{Title: "x23e", OwnerID: 3, Type: project_model.TypeOrganization}
	require.NoError(t, db.Insert(t.Context(), board))
	column := &project_model.Column{ProjectID: board.ID, Title: "x23e", Default: true}
	require.NoError(t, db.Insert(t.Context(), column))
	addCards(t, board.ID, column.ID, 6, 12)

	ctx, resp := boardCtx(t, 4, 3, 0, 2, 5, 0)
	assert.Equal(t, []int64{6}, listed(t, ctx, resp), "repository scope")
	ctx, resp = boardCtx(t, 4, 0, 3, board.ID, column.ID, 0)
	assert.Equal(t, []int64{6}, listed(t, ctx, resp), "organisation scope")

	// public-only token: user 2, project 4, issue 1 of a public and issue 4 of a private repository
	addCards(t, 4, 4, 1, 4)
	for publicOnly, want := range map[bool]int{true: 1, false: 2} {
		ctx, resp = boardCtx(t, 2, 0, 0, 4, 4, 0)
		ctx.PublicOnly = publicOnly
		GetProject(ctx)
		require.Equal(t, http.StatusOK, resp.Code)
		var got api.Project
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
		assert.EqualValues(t, want, got.NumOpenIssues+got.NumClosedIssues, "public only %v", publicOnly)

		ctx, resp = boardCtx(t, 2, 0, 0, 4, 4, 0)
		ctx.PublicOnly = publicOnly
		assert.Len(t, listed(t, ctx, resp), want, "public only %v", publicOnly)
	}
}

func TestProjectItemRoutesNeedTheUnit(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	teamUnits(t, unit.TypeProjects, unit.TypeIssues)
	addCards(t, 2, 5, 6, 12)
	second := &project_model.Column{ProjectID: 2, Title: "x23e"}
	require.NoError(t, db.Insert(t.Context(), second))

	state := func() (cards []*project_model.ProjectIssue, comments int64) {
		require.NoError(t, db.GetEngine(t.Context()).Where("project_id = 2").OrderBy("issue_id").Find(&cards))
		comments, err := db.GetEngine(t.Context()).Count(new(issues_model.Comment))
		require.NoError(t, err)
		return cards, comments
	}
	move := func(issueID int64) int {
		ctx, _ := boardCtx(t, 4, 3, 0, 2, 0, issueID)
		web.SetForm(ctx, &api.MoveProjectIssueOption{ColumnID: second.ID})
		MoveProjectIssue(ctx)
		return ctx.Resp.WrittenStatus()
	}

	cards, comments := state()
	for name, handler := range map[string]func(*context.APIContext){"add": AddIssueToProjectColumn, "remove": RemoveIssueFromProjectColumn} {
		column := int64(5)
		if name == "add" {
			column = second.ID
		}
		ctx, _ := boardCtx(t, 4, 3, 0, 2, column, 12)
		handler(ctx)
		assert.Equal(t, http.StatusNotFound, ctx.Resp.WrittenStatus(), name)
	}
	assert.Equal(t, http.StatusNotFound, move(12))
	after, afterComments := state()
	assert.Equal(t, cards, after)
	assert.Equal(t, comments, afterComments)
	assert.Equal(t, http.StatusNoContent, move(6))

	teamUnits(t, unit.TypeProjects, unit.TypeIssues, unit.TypePullRequests)
	assert.Equal(t, http.StatusNoContent, move(12), "a reader of change requests still moves one")

	addCards(t, 4, 4, 4)
	ctx, _ := boardCtx(t, 2, 0, 0, 4, 4, 4)
	ctx.PublicOnly = true
	RemoveIssueFromProjectColumn(ctx)
	assert.Equal(t, http.StatusNotFound, ctx.Resp.WrittenStatus(), "public-only token")
	unittest.AssertExistsAndLoadBean(t, &project_model.ProjectIssue{ProjectID: 4, IssueID: 4})
}
