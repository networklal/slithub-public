// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user_test // slithub: BR-IAM-04-001

import (
	"net/http"
	"strconv"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry" // slithub: BR-IAM-04-001
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	apirepo "gitea.dev/routers/api/v1/repo"
	webrepo "gitea.dev/routers/web/repo"
	"gitea.dev/routers/web/user"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LR-132: under strict sign-in a restricted account reads nothing of a public repository without a grant.
// User 4 is restricted, team 2 reads code and, per case, one item unit of the now public org3/repo3 (issue 6, pull 12).
func TestRestrictedSearchesOnPublicRepo(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
	for _, c := range []struct {
		units []unit.Type
		want  map[string][]int64 // by the type parameter
		guest bool               // no team grant, only a Guest role on repo3 (no access row)
	}{
		{nil, map[string][]int64{"": nil, "issues": nil, "pulls": nil}, false},
		{[]unit.Type{unit.TypeIssues}, map[string][]int64{"": {6}, "issues": {6}, "pulls": nil}, false},
		{[]unit.Type{unit.TypePullRequests}, map[string][]int64{"": {12}, "issues": nil, "pulls": {12}}, false},
		{nil, map[string][]int64{"": {6}, "issues": {6}, "pulls": nil}, true},
	} {
		require.NoError(t, unittest.PrepareTestDatabase())
		e := db.GetEngine(t.Context())
		// team 2 on repo3 is the only grant of user 4
		_, err := e.Where("user_id = 4").Delete(new(repo_model.Collaboration))
		require.NoError(t, err)
		_, err = e.Exec("DELETE FROM access WHERE user_id = 4")
		require.NoError(t, err)
		_, err = e.Where("uid = 4 AND team_id <> 2").Delete(new(organization.TeamUser))
		require.NoError(t, err)
		_, err = e.Where("team_id = 2 AND repo_id <> 3").Delete(new(organization.TeamRepo))
		require.NoError(t, err)
		_, err = e.Where("owner_id = 4").Cols("owner_id").Update(&repo_model.Repository{OwnerID: 5})
		require.NoError(t, err)
		_, err = e.ID(4).Cols("is_restricted").Update(&user_model.User{IsRestricted: true})
		require.NoError(t, err)
		_, err = e.ID(3).Cols("is_private").Update(&repo_model.Repository{IsPrivate: false})
		require.NoError(t, err)
		_, err = e.In("id", 6, 12).Cols("poster_id").Update(&issues_model.Issue{PosterID: 4})
		require.NoError(t, err)
		_, err = e.Exec("UPDATE team SET authorize = 0 WHERE id = 2")
		require.NoError(t, err)
		_, err = e.Where("team_id = 2").Delete(new(organization.TeamUnit))
		require.NoError(t, err)
		for _, u := range append([]unit.Type{unit.TypeCode}, c.units...) {
			require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: u, AccessMode: perm.AccessModeRead}))
		}

		if c.guest {
			_, err = e.Where("uid = 4").Delete(new(organization.TeamUser))
			require.NoError(t, err)
			require.NoError(t, db.Insert(t.Context(), &role.Assignment{TargetType: role.ScopeRepo, TargetID: 3, PrincipalType: "user", PrincipalID: 4, RoleKey: "guest"}))
		}

		for typ, want := range c.want {
			apiCtx, apiResp := contexttest.MockAPIContext(t, "repos/issues/search?type="+typ)
			contexttest.LoadUser(t, apiCtx, 4)
			apirepo.SearchIssues(apiCtx)
			require.Equal(t, http.StatusOK, apiResp.Code)
			var all []*api.Issue
			require.NoError(t, json.Unmarshal(apiResp.Body.Bytes(), &all))
			var got []int64
			for _, i := range all {
				got = append(got, i.ID)
			}
			assert.ElementsMatch(t, want, got, "REST units %v type %q", c.units, typ)
			assert.Equal(t, strconv.Itoa(len(want)), apiResp.Header().Get("X-Total-Count"), "REST total units %v type %q", c.units, typ)

			webCtx, webResp := contexttest.MockContext(t, "issues/search?type="+typ)
			contexttest.LoadUser(t, webCtx, 4)
			webrepo.SearchIssues(webCtx)
			require.Equal(t, http.StatusOK, webResp.Code)
			all = nil
			require.NoError(t, json.Unmarshal(webResp.Body.Bytes(), &all))
			got = nil
			for _, i := range all {
				got = append(got, i.ID)
			}
			assert.ElementsMatch(t, want, got, "web units %v type %q", c.units, typ)
			assert.Equal(t, strconv.Itoa(len(want)), webResp.Header().Get("X-Total-Count"), "web total units %v type %q", c.units, typ)
		}

		for typ, handler := range map[string]func(*context.Context){"issues": user.Issues, "pulls": user.Pulls} {
			ctx, _ := contexttest.MockContext(t, typ+"?type=created_by&state=open")
			contexttest.LoadUser(t, ctx, 4)
			handler(ctx)
			require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
			issues, _ := ctx.Data["Issues"].(issues_model.IssueList)
			var got []int64
			for _, i := range issues {
				got = append(got, i.ID)
			}
			assert.ElementsMatch(t, c.want[typ], got, "personal %s units %v", typ, c.units)
			stats, _ := ctx.Data["IssueStats"].(*issues_model.IssueStats)
			require.NotNil(t, stats)
			assert.EqualValues(t, len(c.want[typ]), stats.OpenCount, "personal %s count units %v", typ, c.units)
		}
	}
}

// LR-132: team 2 reads only the code of org3/repo3, org3 is two levels below org 17; a Reporter role up there
// keeps the items of the private repository in the group lists and the search. A restricted account under strict
// sign-in with no team keeps them by that role on the public repository.
func TestInheritedRoleKeepsItemsInLists(t *testing.T) {
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
	t.Cleanup(func() { registry.Replace(nil) })                                                                                                                                   // slithub: BR-IAM-04-001
	for _, c := range []struct{ hasRole, restricted, lowered bool }{{}, {hasRole: true}, {restricted: true}, {hasRole: true, restricted: true}, {hasRole: true, lowered: true}} { // slithub: BR-IAM-04-001
		hasRole := c.hasRole
		registry.Replace(nil) // slithub: BR-IAM-04-001
		if c.lowered {        // the existing tree is deeper than the value now // slithub: BR-IAM-04-001
			registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyGroupsMaxDepth, Value: int64(1)}}) // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
		require.NoError(t, unittest.PrepareTestDatabase())
		e := db.GetEngine(t.Context())
		_, err := e.Exec("UPDATE team SET authorize = 0 WHERE id = 2")
		require.NoError(t, err)
		_, err = e.Where("team_id = 2").Delete(new(organization.TeamUnit))
		require.NoError(t, err)
		require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: unit.TypeCode, AccessMode: perm.AccessModeRead}))
		require.NoError(t, db.Insert(t.Context(),
			&slithub_group_model.GroupTree{OrgID: 19, ParentID: 17, Segment: "mid", LowerSegment: "mid", Depth: 2},
			&slithub_group_model.GroupTree{OrgID: 3, ParentID: 19, Segment: "sub", LowerSegment: "sub", Depth: 3}))
		if c.restricted {
			_, err = e.ID(4).Cols("is_restricted").Update(&user_model.User{IsRestricted: true})
			require.NoError(t, err)
			_, err = e.ID(3).Cols("is_private").Update(&repo_model.Repository{IsPrivate: false})
			require.NoError(t, err)
			_, err = e.Where("uid = 4").Delete(new(organization.TeamUser))
			require.NoError(t, err)
			_, err = e.Exec("DELETE FROM access WHERE user_id = 4")
			require.NoError(t, err)
			_, err = e.Where("user_id = 4").Delete(new(repo_model.Collaboration))
			require.NoError(t, err)
		}
		require.NoError(t, db.Insert(t.Context(), &organization.OrgUser{UID: 4, OrgID: 17}))
		var wantIssues, wantPulls []int64
		if hasRole {
			require.NoError(t, db.Insert(t.Context(), &role.Assignment{TargetType: role.ScopeOrg, TargetID: 17, PrincipalType: "user", PrincipalID: 4, RoleKey: "reporter"}))
			wantIssues, wantPulls = []int64{6}, []int64{12}
		}

		for typ, l := range map[string]struct {
			handler func(*context.Context)
			want    []int64
		}{"issues": {user.Issues, wantIssues}, "pulls": {user.Pulls, wantPulls}} {
			ctx, _ := contexttest.MockContext(t, "org3/"+typ+"?state=open")
			contexttest.LoadUser(t, ctx, 4)
			ctx.SetPathParam("org", "org3")
			ctx.Org = &context.Organization{Organization: unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})}
			l.handler(ctx)
			require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
			issues, _ := ctx.Data["Issues"].(issues_model.IssueList)
			var got []int64
			for _, i := range issues {
				if i.RepoID == 3 {
					got = append(got, i.ID)
				}
			}
			assert.ElementsMatch(t, l.want, got, "group list %s %+v", typ, c)

			webCtx, webResp := contexttest.MockContext(t, "issues/search?owner=org3&type="+typ)
			contexttest.LoadUser(t, webCtx, 4)
			webrepo.SearchIssues(webCtx)
			require.Equal(t, http.StatusOK, webResp.Code)
			var all []*api.Issue
			require.NoError(t, json.Unmarshal(webResp.Body.Bytes(), &all))
			got = nil
			for _, i := range all {
				if i.ID == 6 || i.ID == 12 {
					got = append(got, i.ID)
				}
			}
			assert.ElementsMatch(t, l.want, got, "search %s %+v", typ, c)
		}
	}
}
