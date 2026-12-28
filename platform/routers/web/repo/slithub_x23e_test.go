// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-IAM-04-001

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	project_model "gitea.dev/models/project"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestViewProjectNeedsTheUnitOfTheItem(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	e := db.GetEngine(t.Context())
	_, err := e.Exec("UPDATE team SET authorize = 0 WHERE id = 2")
	require.NoError(t, err)
	_, err = e.Where("team_id = 2").Delete(new(organization.TeamUnit))
	require.NoError(t, err)
	for _, u := range []unit.Type{unit.TypeProjects, unit.TypeIssues} {
		require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: u, AccessMode: perm.AccessModeRead}))
	}
	for _, id := range []int64{6, 12} {
		require.NoError(t, db.Insert(t.Context(), &project_model.ProjectIssue{ProjectID: 2, IssueID: id, ProjectColumnID: 5}))
	}

	ctx, _ := contexttest.MockContext(t, "org3/repo3/projects/2")
	contexttest.LoadUser(t, ctx, 4)
	contexttest.LoadRepo(t, ctx, 3)
	ctx.SetPathParam("id", "2")
	ViewProject(ctx)
	require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
	issues := ctx.Data["IssuesMap"].(map[int64]issues_model.IssueList)[5]
	require.Len(t, issues, 1)
	assert.EqualValues(t, 6, issues[0].ID)
	columns := ctx.Data["Columns"].(project_model.ColumnList)
	require.Len(t, columns, 1)
	assert.EqualValues(t, 1, columns[0].NumIssues)
}
