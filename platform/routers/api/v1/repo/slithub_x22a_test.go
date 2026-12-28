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
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LR-132: team 2 (user 4) reads code and, per case, one item unit of the private org3/repo3 (issue 6, pull 12).
func TestSearchIssuesNeedsTheUnitOfTheItem(t *testing.T) {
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
		ctx, resp := contexttest.MockAPIContext(t, "repos/issues/search?owner=org3&type="+c.typ)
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

// LR-80: the REST create answers 403, not 500, to a new tag without code write.
func TestCreateReleaseTagRefusalIs403(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, resp := contexttest.MockAPIContext(t, "user2/repo1/releases")
	contexttest.LoadUser(t, ctx, 4)
	contexttest.LoadRepo(t, ctx, 1)
	contexttest.LoadGitRepo(t, ctx)
	defer ctx.Repo.GitRepo.Close()
	web.SetForm(ctx, &api.CreateReleaseOption{TagName: "x22a-rest", Target: "master", Title: "x22a-rest"})
	CreateRelease(ctx)
	assert.Equal(t, http.StatusForbidden, resp.Code)
}

// LR-132: an auditor keeps both kinds although the team reads only the code.
func TestSearchIssuesKeepsAuditor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	codeOnlyTeam2(t)
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 4, true))
	defer func() { require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 4, false)) }()
	ids, _ := searchOrg3(t, "owner=org3")
	assert.Subset(t, ids, []int64{6, 12})
}

// LR-132: a comment of a change request is found when the person reads change requests only.
func TestSearchIssuesByCommentOfPullOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	codeOnlyTeam2(t, unit.TypePullRequests)
	require.NoError(t, db.Insert(t.Context(), &issues_model.Comment{Type: issues_model.CommentTypeComment, IssueID: 12, PosterID: 2, Content: "424242"}))
	ids, total := searchOrg3(t, "owner=org3&q=424242")
	assert.Equal(t, []int64{12}, ids)
	assert.Equal(t, "1", total)
}

func codeOnlyTeam2(t *testing.T, more ...unit.Type) {
	_, err := db.GetEngine(t.Context()).Exec("UPDATE team SET authorize = 0 WHERE id = 2")
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).Where("team_id = 2").Delete(new(organization.TeamUnit))
	require.NoError(t, err)
	for _, u := range append([]unit.Type{unit.TypeCode}, more...) {
		require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: u, AccessMode: perm.AccessModeRead}))
	}
}

func searchOrg3(t *testing.T, query string) ([]int64, string) {
	ctx, resp := contexttest.MockAPIContext(t, "repos/issues/search?"+query)
	contexttest.LoadUser(t, ctx, 4)
	SearchIssues(ctx)
	require.Equal(t, http.StatusOK, resp.Code)
	var all []*api.Issue
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &all))
	var ids []int64
	for _, i := range all {
		ids = append(ids, i.ID)
	}
	return ids, resp.Header().Get("X-Total-Count")
}
