// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-IAM-04-001

import (
	"net/http"
	"strconv"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	project_model "gitea.dev/models/project"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LR-132: team 2 (user 4) reads code and, per case, one item unit of the private org3/repo3 (issue 6, pull 12).
func TestWebSearchIssuesNeedsTheUnitOfTheItem(t *testing.T) {
	for _, c := range []struct {
		units []unit.Type
		typ   string
		want  []int64
	}{
		{nil, "", nil},
		{nil, "issues", nil},
		{nil, "pulls", nil},
		{[]unit.Type{unit.TypeIssues}, "", []int64{6}},
		{[]unit.Type{unit.TypeIssues}, "issues", []int64{6}},
		{[]unit.Type{unit.TypeIssues}, "pulls", nil},
		{[]unit.Type{unit.TypePullRequests}, "", []int64{12}},
		{[]unit.Type{unit.TypePullRequests}, "issues", nil},
		{[]unit.Type{unit.TypePullRequests}, "pulls", []int64{12}},
		{[]unit.Type{unit.TypeIssues, unit.TypePullRequests}, "", []int64{6, 12}},
	} {
		require.NoError(t, unittest.PrepareTestDatabase())
		_, err := db.GetEngine(t.Context()).Exec("UPDATE team SET authorize = 0 WHERE id = 2")
		require.NoError(t, err)
		_, err = db.GetEngine(t.Context()).Where("team_id = 2").Delete(new(organization.TeamUnit))
		require.NoError(t, err)
		for _, u := range append([]unit.Type{unit.TypeCode}, c.units...) {
			require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: u, AccessMode: perm.AccessModeRead}))
		}
		ctx, resp := contexttest.MockContext(t, "issues/search?owner=org3&type="+c.typ)
		contexttest.LoadUser(t, ctx, 4)
		SearchIssues(ctx)
		require.Equal(t, http.StatusOK, resp.Code)
		var all []*api.Issue
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &all))
		var got []int64
		public := 0 // issues 16 and 17 of the public org3/repo32 are everyone's
		for _, i := range all {
			if i.ID == 16 || i.ID == 17 {
				public++
				continue
			}
			got = append(got, i.ID)
		}
		assert.ElementsMatch(t, c.want, got, "units %v type %q", c.units, c.typ)
		assert.Equal(t, strconv.Itoa(len(c.want)+public), resp.Header().Get("X-Total-Count"), "units %v type %q", c.units, c.typ)
	}
}

// LR-133: team 2 (user 4) writes one item unit of org3/repo3 and only reads the other.
func TestIssueWritesNeedTheUnitOfEveryItem(t *testing.T) {
	for _, c := range []struct {
		writes, reads unit.Type
		own, other    int64
	}{
		{unit.TypeIssues, unit.TypePullRequests, 6, 12},
		{unit.TypePullRequests, unit.TypeIssues, 12, 6},
	} {
		require.NoError(t, unittest.PrepareTestDatabase())
		_, err := db.GetEngine(t.Context()).Exec("UPDATE team SET authorize = 0 WHERE id = 2")
		require.NoError(t, err)
		_, err = db.GetEngine(t.Context()).Where("team_id = 2").Delete(new(organization.TeamUnit))
		require.NoError(t, err)
		for u, mode := range map[unit.Type]perm.AccessMode{c.writes: perm.AccessModeWrite, c.reads: perm.AccessModeRead, unit.TypeProjects: perm.AccessModeWrite} {
			require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: u, AccessMode: mode}))
		}
		column := &project_model.Column{ProjectID: 2, Title: "x22a"}
		require.NoError(t, db.Insert(t.Context(), column))
		require.NoError(t, db.Insert(t.Context(), &project_model.ProjectIssue{ProjectID: 2, IssueID: c.other}))
		require.NoError(t, db.Insert(t.Context(), &issues_model.IssueLabel{IssueID: c.own, LabelID: 1}))

		call := func(handler func(*context.Context), path string, form any) int {
			ctx, _ := contexttest.MockContext(t, path)
			contexttest.LoadUser(t, ctx, 4)
			contexttest.LoadRepo(t, ctx, 3)
			ctx.SetPathParam("index", map[int64]string{6: "1", 12: "2"}[c.other])
			if form != nil {
				web.SetForm(ctx, form)
			}
			handler(ctx)
			return ctx.Resp.WrittenStatus()
		}
		mixed := "?issue_ids=6,12"
		one := "?issue_ids=" + strconv.FormatInt(c.other, 10)
		for name, status := range map[string]int{
			"status":    call(UpdateIssueStatus, "issues/status"+mixed+"&action=close", nil),
			"milestone": call(UpdateIssueMilestone, "issues/milestone"+one+"&id=0", nil),
			"labels":    call(UpdateIssueLabel, "issues/labels"+mixed+"&action=clear", nil),
			"assignee":  call(UpdateIssueAssignee, "issues/assignee"+one+"&action=clear", nil),
			"column":    call(UpdateIssueProjectColumn, "issues/projects/column?issue_id="+strconv.FormatInt(c.other, 10)+"&id="+strconv.FormatInt(column.ID, 10), nil),
			"projects":  call(UpdateIssueProject, "issues/projects"+one, nil),
			"lock":      call(LockIssue, "issues/lock", &forms.IssueLockForm{}),
		} {
			assert.Equal(t, http.StatusNotFound, status, "%s writes %v", name, c.writes)
		}
		for _, id := range []int64{6, 12} {
			issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: id})
			assert.False(t, issue.IsClosed)
			assert.False(t, issue.IsLocked)
		}
		unittest.AssertExistsAndLoadBean(t, &issues_model.IssueLabel{IssueID: c.own, LabelID: 1})
		unittest.AssertExistsAndLoadBean(t, &project_model.ProjectIssue{ProjectID: 2, IssueID: c.other})
		_, err = db.GetEngine(t.Context()).ID(c.other).Cols("is_locked").Update(&issues_model.Issue{IsLocked: true})
		require.NoError(t, err)
		assert.Equal(t, http.StatusNotFound, call(UnlockIssue, "issues/unlock", nil))
		assert.Equal(t, http.StatusOK, call(UpdateIssueStatus, "issues/status?action=close&issue_ids="+strconv.FormatInt(c.own, 10), nil))
	}
}

// LR-80: the web form answers a refused tag with 403, not a server error.
func TestNewReleaseTagRefusalIs403(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, _ := contexttest.MockContext(t, "user2/repo1/releases/new")
	contexttest.LoadUser(t, ctx, 4)
	contexttest.LoadRepo(t, ctx, 1)
	contexttest.LoadGitRepo(t, ctx)
	defer ctx.Repo.GitRepo.Close()
	web.SetForm(ctx, &forms.NewReleaseForm{TagName: "x22a-web", Target: "master", Title: "x22a-web"})
	NewReleasePost(ctx)
	assert.Equal(t, http.StatusForbidden, ctx.Resp.WrittenStatus())
}
