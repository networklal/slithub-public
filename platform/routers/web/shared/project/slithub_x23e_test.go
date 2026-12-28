// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package project // slithub: BR-IAM-04-001

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	project_model "gitea.dev/models/project"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMoveIssuesOnlyReadable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	e := db.GetEngine(t.Context())
	_, err := e.Exec("UPDATE team SET authorize = 0 WHERE id = 2")
	require.NoError(t, err)
	grant := func(units map[unit.Type]perm.AccessMode) {
		_, err := e.Where("team_id = 2").Delete(new(organization.TeamUnit))
		require.NoError(t, err)
		for u, mode := range units {
			require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: u, AccessMode: mode}))
		}
	}

	orgBoard := &project_model.Project{Title: "x23e", OwnerID: 3, Type: project_model.TypeOrganization}
	require.NoError(t, db.Insert(t.Context(), orgBoard))
	orgColumn := &project_model.Column{ProjectID: orgBoard.ID, Title: "x23e", Default: true}
	require.NoError(t, db.Insert(t.Context(), orgColumn))

	for _, board := range []struct {
		projectID, from int64
		repo            bool
	}{{2, 5, true}, {orgBoard.ID, orgColumn.ID, false}} {
		grant(map[unit.Type]perm.AccessMode{unit.TypeProjects: perm.AccessModeWrite, unit.TypeIssues: perm.AccessModeRead})
		to := &project_model.Column{ProjectID: board.projectID, Title: "to"}
		require.NoError(t, db.Insert(t.Context(), to))
		for _, id := range []int64{6, 12} {
			_, err = e.Where("issue_id = ?", id).Delete(new(project_model.ProjectIssue))
			require.NoError(t, err)
			require.NoError(t, db.Insert(t.Context(), &project_model.ProjectIssue{ProjectID: board.projectID, IssueID: id, ProjectColumnID: board.from}))
		}
		post := func(ids ...int64) int {
			ctx, _ := contexttest.MockContext(t, "org3/projects")
			contexttest.LoadUser(t, ctx, 4)
			if board.repo {
				contexttest.LoadRepo(t, ctx, 3)
			} else {
				ctx.ContextUser = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
			}
			ctx.SetPathParam("id", strconv.FormatInt(board.projectID, 10))
			ctx.SetPathParam("columnID", strconv.FormatInt(to.ID, 10))
			var list []string
			for i, id := range ids {
				list = append(list, `{"issueID":`+strconv.FormatInt(id, 10)+`,"sorting":`+strconv.Itoa(i)+`}`)
			}
			ctx.Req.Body = io.NopCloser(strings.NewReader(`{"issues":[` + strings.Join(list, ",") + `]}`))
			MoveIssues(ctx)
			return ctx.Resp.WrittenStatus()
		}
		column := func(id int64) int64 {
			return unittest.AssertExistsAndLoadBean(t, &project_model.ProjectIssue{ProjectID: board.projectID, IssueID: id}).ProjectColumnID
		}
		comments := func() int64 {
			n, err := e.Count(new(issues_model.Comment))
			require.NoError(t, err)
			return n
		}

		before := comments()
		assert.Equal(t, http.StatusNotFound, post(6, 12), "board %d", board.projectID)
		assert.Equal(t, board.from, column(6))
		assert.Equal(t, board.from, column(12))
		assert.Equal(t, before, comments())

		assert.Equal(t, http.StatusOK, post(6), "board %d", board.projectID)
		assert.Equal(t, to.ID, column(6))
		assert.Equal(t, board.from, column(12))

		grant(map[unit.Type]perm.AccessMode{unit.TypeProjects: perm.AccessModeWrite, unit.TypeIssues: perm.AccessModeRead, unit.TypePullRequests: perm.AccessModeRead})
		assert.Equal(t, http.StatusOK, post(6, 12), "board %d", board.projectID)
		assert.Equal(t, to.ID, column(12))
	}
}
