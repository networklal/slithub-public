// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: 0010

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	"gitea.dev/modules/private"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/tests"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// F5 test debt (review-twenty-slices.md:375, contract X8b 4.17 part A).

// TestGroupTokenLackingReadOrganizationCannotListSubgroups: a token lacking read:organization cannot list subgroups.
func TestGroupTokenLackingReadOrganizationCannotListSubgroups(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	token := slithubToken(t, "user2", auth_model.AccessTokenScopeReadUser)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/orgs/org3/subgroups").AddTokenAuth(token), http.StatusForbidden)
	ok := slithubToken(t, "user2", auth_model.AccessTokenScopeReadOrganization)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/orgs/org3/subgroups").AddTokenAuth(ok), http.StatusOK)
}

// TestGroupAnonymousNewSubgroupRedirectsToSignIn: an anonymous GET /org/{org}/subgroups/new redirects to sign-in.
func TestGroupAnonymousNewSubgroupRedirectsToSignIn(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	resp := MakeRequest(t, NewRequest(t, "GET", "/org/org3/subgroups/new"), http.StatusSeeOther)
	assert.True(t, strings.Contains(resp.Header().Get("Location"), "/user/login"), resp.Header().Get("Location"))
}

// TestGroupListSubgroupsFiltersBeforePaging: orgs A and B, users r, w, x: each user pages through exactly the subgroups
// it may see; the invisible subgroups are filtered before paging (F5, X11-37, BR-ORG-01-015).
func TestGroupListSubgroupsFiltersBeforePaging(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	w := slithubToken(t, "user2", auth_model.AccessTokenScopeWriteOrganization)
	MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs", &api.CreateOrgOption{UserName: "x11c-org-b"}).AddTokenAuth(w), http.StatusCreated)
	internal := map[string]string{}
	for _, org := range []string{"org3", "x11c-org-b"} {
		for _, sg := range []api.SlithubCreateSubgroupOption{{Name: "x11c-private", Visibility: "private"}, {Name: "x11c-public", Visibility: "public"}} {
			resp := MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs/"+org+"/subgroups", &sg).AddTokenAuth(w), http.StatusCreated)
			internal[org+"/"+sg.Name] = DecodeJSON(t, resp, &api.SlithubGroup{}).Name
		}
	}
	// r (user8) reads the private subgroup of A only
	MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs/"+internal["org3/x11c-private"]+"/memberships",
		map[string]string{"username": "user8", "role": "member"}).AddTokenAuth(w), http.StatusCreated)

	pageAll := func(user, org string) []string {
		token := slithubToken(t, user, auth_model.AccessTokenScopeReadOrganization)
		var seen, totals []string
		for page := 1; page < 10; page++ {
			resp := MakeRequest(t, NewRequest(t, "GET", fmt.Sprintf("/api/v1/orgs/%s/subgroups?page=%d&limit=1", org, page)).AddTokenAuth(token), http.StatusOK)
			list := DecodeJSON(t, resp, []*api.SlithubGroup{})
			totals = append(totals, resp.Header().Get("X-Total-Count"))
			if len(list) == 0 {
				break
			}
			assert.Len(t, list, 1, "%s %s page %d", user, org, page)
			for _, g := range list {
				seen = append(seen, g.Segment)
			}
		}
		for _, total := range totals {
			assert.Equal(t, strconv.Itoa(len(seen)), total, "%s %s X-Total-Count", user, org)
		}
		return seen
	}
	for _, c := range []struct {
		user, org string
		want      []string
	}{
		{"user2", "org3", []string{"x11c-private", "x11c-public"}},
		{"user2", "x11c-org-b", []string{"x11c-private", "x11c-public"}},
		{"user8", "org3", []string{"x11c-private", "x11c-public"}},
		{"user8", "x11c-org-b", []string{"x11c-public"}},
		{"user5", "org3", []string{"x11c-public"}},
		{"user5", "x11c-org-b", []string{"x11c-public"}},
	} {
		assert.ElementsMatch(t, c.want, pageAll(c.user, c.org), "%s %s", c.user, c.org)
	}
}

// renameSubgroup creates a public subgroup of org3 named from and renames it to to; it returns the internal name.
func renameSubgroup(t *testing.T, owner, from, to string) string {
	t.Helper()
	resp := MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs/org3/subgroups", &api.SlithubCreateSubgroupOption{Name: from, Visibility: "public"}).AddTokenAuth(owner), http.StatusCreated)
	g := DecodeJSON(t, resp, &api.SlithubGroup{})
	MakeRequest(t, NewRequestWithJSON(t, "PATCH", "/api/v1/orgs/"+g.Name+"/group", &api.SlithubMoveGroupOption{Name: to}).AddTokenAuth(owner), http.StatusOK)
	return g.Name
}

// TestGroupAnonymousOldPathRedirectsToSignIn: an anonymous GET of the old path of a renamed group gets the sign-in
// redirect, never the new path (F5 D4a, X11-37, BR-ORG-01-013).
func TestGroupAnonymousOldPathRedirectsToSignIn(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	owner := slithubToken(t, "user2", auth_model.AccessTokenScopeWriteOrganization)
	renameSubgroup(t, owner, "x11c-old", "x11c-new")
	resp := MakeRequest(t, NewRequest(t, "GET", "/org3/x11c-old"), http.StatusSeeOther)
	loc := resp.Header().Get("Location")
	assert.Contains(t, loc, "/user/login")
	assert.NotContains(t, loc, "x11c-new")
}

// TestGroupOldPathOfPrivateGroup404: the old path of a renamed group made private answers 404 to a user who cannot
// see it and 301 to its owner (F5 D4a, X11-37, BR-ORG-01-015).
func TestGroupOldPathOfPrivateGroup404(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	owner := slithubToken(t, "user2", auth_model.AccessTokenScopeWriteOrganization)
	name := renameSubgroup(t, owner, "x11c-priv-old", "x11c-priv-new")
	MakeRequest(t, NewRequestWithJSON(t, "PATCH", "/api/v1/orgs/"+name, map[string]string{"visibility": "private"}).AddTokenAuth(owner), http.StatusOK)
	loginUser(t, "user5").MakeRequest(t, NewRequest(t, "GET", "/org3/x11c-priv-old"), http.StatusNotFound)
	resp := loginUser(t, "user2").MakeRequest(t, NewRequest(t, "GET", "/org3/x11c-priv-old"), http.StatusMovedPermanently)
	assert.Contains(t, resp.Header().Get("Location"), "/org3/x11c-priv-new")
}

// TestGroupSSHCloneEscapedOwner: the serv command with the escaped group path org3%2F<segment> as owner reaches the
// repository of the subgroup (F5 H4, X11-37, BR-ORG-01-013).
func TestGroupSSHCloneEscapedOwner(t *testing.T) {
	onGiteaRun(t, func(t *testing.T, _ *url.URL) {
		owner := slithubToken(t, "user2", auth_model.AccessTokenScopeWriteOrganization, auth_model.AccessTokenScopeWriteRepository)
		resp := MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs/org3/subgroups", &api.SlithubCreateSubgroupOption{Name: "x11c-ssh"}).AddTokenAuth(owner), http.StatusCreated)
		g := DecodeJSON(t, resp, &api.SlithubGroup{})
		resp = MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs/"+g.Name+"/repos", &api.CreateRepoOption{Name: "x11c-ssh-repo"}).AddTokenAuth(owner), http.StatusCreated)
		repo := DecodeJSON(t, resp, &api.Repository{})
		// key 1 is user2's fixture key, renewed so that ssh.key_max_lifetime_days does not refuse it;
		// private.ServCommand path-escapes the owner, so the route sees org3%2Fx11c-ssh
		_, err := db.GetEngine(t.Context()).Exec("UPDATE public_key SET created_unix = ? WHERE id = 1", timeutil.TimeStampNow())
		require.NoError(t, err)
		results, extra := private.ServCommand(t.Context(), 1, "org3/x11c-ssh", "x11c-ssh-repo", perm.AccessModeRead, "git-upload-pack", "")
		require.NoError(t, extra.Error, extra.UserMsg)
		assert.Equal(t, repo.ID, results.RepoID)
		assert.Equal(t, g.Name, results.OwnerName)
	})
}

// TestGroupMoveEventReadable: a group_move event is readable through GET /api/v1/admin/audit/events (F5).
func TestGroupMoveEventReadable(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	slithubAdminTwoFactor(t)
	owner := slithubToken(t, "user2", auth_model.AccessTokenScopeWriteOrganization)
	resp := MakeRequest(t, NewRequestWithJSON(t, "POST", "/api/v1/orgs/org3/subgroups", &api.SlithubCreateSubgroupOption{Name: "x10-move"}).AddTokenAuth(owner), http.StatusCreated)
	g := DecodeJSON(t, resp, &api.SlithubGroup{})
	MakeRequest(t, NewRequestWithJSON(t, "PATCH", "/api/v1/orgs/"+g.Name+"/group", &api.SlithubMoveGroupOption{Name: "x10-moved"}).AddTokenAuth(owner), http.StatusOK)
	admin := slithubToken(t, "user1", auth_model.AccessTokenScopeAll)
	resp = MakeRequest(t, NewRequest(t, "GET", "/api/v1/admin/audit/events?action=group_move").AddTokenAuth(admin), http.StatusOK)
	assert.Contains(t, resp.Body.String(), "group_move")
}
