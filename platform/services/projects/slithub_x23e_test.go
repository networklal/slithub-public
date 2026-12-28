// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package project // slithub: BR-IAM-04-001

import (
	"slices"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	project_model "gitea.dev/models/project"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/slithub/role"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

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

// checkBoard asserts the listed items and the three numbers of a board as doer (0 is a signed-out person) sees them.
func checkBoard(t *testing.T, project *project_model.Project, doerID int64, want []int64, closed int, arm string) {
	var doer *user_model.User
	if doerID != 0 {
		doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: doerID})
	}
	opts := &issues_model.IssuesOptions{}
	require.NoError(t, ScopeToReadable(t.Context(), project, doer, opts))
	columns, err := LoadIssuesFromProject(t.Context(), project, opts)
	require.NoError(t, err)
	var got []int64
	for _, list := range columns {
		for _, issue := range list {
			got = append(got, issue.ID)
		}
	}
	slices.Sort(got)
	assert.Equal(t, want, got, "items, %s", arm)
	require.NoError(t, LoadIssueNumbersForProject(t.Context(), project, doer))
	assert.EqualValues(t, len(want), project.NumIssues, "all, %s", arm)
	assert.EqualValues(t, closed, project.NumClosedIssues, "closed, %s", arm)
	assert.EqualValues(t, len(want)-closed, project.NumOpenIssues, "open, %s", arm)
}

func TestOwnerBoardNeedsTheUnitOfTheItem(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	board := &project_model.Project{Title: "x23e", OwnerID: 3, Type: project_model.TypeOrganization}
	require.NoError(t, db.Insert(t.Context(), board))
	column := &project_model.Column{ProjectID: board.ID, Title: "x23e", Default: true}
	require.NoError(t, db.Insert(t.Context(), column))
	for _, id := range []int64{6, 12} {
		require.NoError(t, db.Insert(t.Context(), &project_model.ProjectIssue{ProjectID: board.ID, IssueID: id, ProjectColumnID: column.ID}))
	}
	code, issues, pulls := unit.TypeCode, unit.TypeIssues, unit.TypePullRequests
	for _, c := range []struct {
		arm     string
		units   []unit.Type
		auditor bool
		want    []int64
	}{
		{"issues", []unit.Type{code, issues}, false, []int64{6}},
		{"change requests", []unit.Type{code, pulls}, false, []int64{12}},
		{"both", []unit.Type{code, issues, pulls}, false, []int64{6, 12}},
		{"code only", []unit.Type{code}, false, nil},
		{"auditor", []unit.Type{code}, true, []int64{6, 12}},
	} {
		teamUnits(t, c.units...)
		require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 4, c.auditor))
		checkBoard(t, board, 4, c.want, 0, c.arm)
	}

	e := db.GetEngine(t.Context())
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 4, false))
	_, err := e.Where("uid = 4 AND team_id = 2").Delete(new(organization.TeamUser))
	require.NoError(t, err)
	_, err = e.Exec("DELETE FROM access WHERE user_id = 4 AND repo_id = 3")
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &role.Assignment{TargetType: role.ScopeRepo, TargetID: 3, PrincipalType: role.PrincipalUser, PrincipalID: 4, RoleKey: "guest"}))
	checkBoard(t, board, 4, []int64{6}, 0, "guest role")

	checkBoard(t, board, 5, nil, 0, "stranger")
	checkBoard(t, board, 0, nil, 0, "signed out")
	_, err = e.ID(3).Cols("is_private").Update(&repo_model.Repository{IsPrivate: false})
	require.NoError(t, err)
	checkBoard(t, board, 5, []int64{6, 12}, 0, "stranger, public")
	checkBoard(t, board, 0, []int64{6, 12}, 0, "signed out, public")

	require.NoError(t, db.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedUnix: 1, DueUnix: 1}))
	for _, doer := range []int64{0, 1, 4, 5} {
		checkBoard(t, board, doer, nil, 0, "waiting for deletion")
	}
}

func TestRepoBoardNeedsTheUnitOfTheItem(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	board := unittest.AssertExistsAndLoadBean(t, &project_model.Project{ID: 2})
	for _, id := range []int64{6, 12} {
		require.NoError(t, db.Insert(t.Context(), &project_model.ProjectIssue{ProjectID: 2, IssueID: id, ProjectColumnID: 5}))
	}
	_, err := db.GetEngine(t.Context()).ID(12).Cols("is_closed").NoAutoTime().Update(&issues_model.Issue{IsClosed: true})
	require.NoError(t, err)
	for _, c := range []struct {
		arm    string
		units  []unit.Type
		want   []int64
		closed int
	}{
		{"issues", []unit.Type{unit.TypeIssues}, []int64{6}, 0},
		{"change requests", []unit.Type{unit.TypePullRequests}, []int64{12}, 1},
		{"both", []unit.Type{unit.TypeIssues, unit.TypePullRequests}, []int64{6, 12}, 1},
		{"projects only", []unit.Type{unit.TypeProjects}, nil, 0},
	} {
		teamUnits(t, c.units...)
		checkBoard(t, board, 4, c.want, c.closed, c.arm)
	}

	public := unittest.AssertExistsAndLoadBean(t, &project_model.Project{ID: 1})
	opts := &issues_model.IssuesOptions{ProjectIDs: []int64{1}}
	require.NoError(t, ScopeToReadable(t.Context(), public, nil, opts))
	count, err := issues_model.CountIssues(t.Context(), opts)
	require.NoError(t, err)
	assert.EqualValues(t, 4, count)

	assert.Error(t, ScopeToReadable(t.Context(), &project_model.Project{ID: 99, RepoID: 999999}, nil, &issues_model.IssuesOptions{}))
}
