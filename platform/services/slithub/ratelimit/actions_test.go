// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCatalogMatch(t *testing.T) {
	cases := []struct {
		r            router
		method, path string
		want         string // first action, "" for none
	}{
		{routerAPI, "GET", "/api/v1/orgs/o/members", "members"},
		{routerAPI, "GET", "/api/v1/orgs/o/public_members", "members"},
		{routerAPI, "GET", "/api/v1/orgs/o/members/u", ""},
		{routerAPI, "GET", "/api/v1/teams/5/members", "members"},
		{routerAPI, "GET", "/api/v1/teams/x/members", ""},
		{routerAPI, "GET", "/api/v1/repos/o/r/collaborators", "members"},
		{routerAPI, "GET", "/api/v1/repos/search", "search"},
		{routerAPI, "GET", "/api/v1/repos/issues/search", "search"},
		{routerAPI, "GET", "/api/v1/repos/o/search", ""},
		{routerWeb, "GET", "/explore/repos", "search"},
		{routerWeb, "GET", "/explore/topics", ""},
		{routerWeb, "GET", "/o/r/search", "search"},
		{routerWeb, "GET", "/user/search_candidates", "autocomplete"},
		{routerWeb, "GET", "/org/o/teams/-/search", "autocomplete"},
		{routerWeb, "GET", "/o/r/issues/search", "autocomplete"},
		{routerAPI, "POST", "/api/v1/repos/o/r/issues", ""},
		{routerAPI, "GET", "/api/v1/repos/o/r/issues", ""},
		{routerWeb, "POST", "/o/r/issues/new", ""},
		{routerAPI, "POST", "/api/v1/user/repos", ""},
		{routerAPI, "POST", "/api/v1/admin/users/u/repos", ""},
		{routerAPI, "POST", "/api/v1/user/keys", ""},
		{routerWeb, "POST", "/repo/create", ""},
		{routerAPI, "POST", "/api/v1/orgs", ""},
		{routerAPI, "POST", "/api/v1/orgs/o/subgroups", ""},
		{routerAPI, "POST", "/api/v1/admin/users/u/orgs", ""},
		{routerWeb, "POST", "/org/create", ""},
		{routerAPI, "POST", "/api/v1/repos/migrate", ""},
		{routerWeb, "POST", "/repo/migrate", ""},
		{routerAPI, "POST", "/api/v1/repos/o/r/pulls", ""},
		{routerAPI, "POST", "/api/v1/repos/o/r/releases", ""},
		{routerAPI, "POST", "/api/v1/repos/o/r/issues/3/comments", ""},
		{routerAPI, "POST", "/api/v1/repos/o/r/issues/x/comments", ""},
		{routerWeb, "POST", "/o/r/issues/3/comments", ""},
		{routerWeb, "POST", "/o/r/compare/main...x", ""},
		{routerWeb, "POST", "/o/r/releases/new", ""},
		{routerWeb, "POST", "/login/oauth/access_token", "oauth_token"},
		{routerWeb, "POST", "/login/oauth/authorize", ""},
		{routerWeb, "GET", "/-/search", "search"},
		{routerWeb, "GET", "/o/-/code", "search"},
		{routerWeb, "GET", "/g1/g2/-/code", "search"},
		{routerWeb, "GET", "/o/r/commits/branch/main/search", "search"},
		{routerWeb, "GET", "/o/r/commits/branch/feature/x/search", "search"},
		{routerWeb, "GET", "/g1/g2/r/commits/tag/v1/search", "search"},
		{routerWeb, "GET", "/o/r/commits/branch/main", ""},
		{routerWeb, "HEAD", "/-/search", "search"},
		{routerAPI, "HEAD", "/api/v1/repos/search", "search"},
		{routerAPI, "HEAD", "/api/v1/orgs/o/members", "members"},
		{routerWeb, "HEAD", "/login/oauth/access_token", ""},
	}
	for _, c := range cases {
		got := matches(c.r, c.method, c.path, true, true)
		if c.want == "" {
			assert.Empty(t, got, c.path)
		} else if assert.NotEmpty(t, got, c.path) {
			assert.Equal(t, c.want, got[0], c.path)
		}
	}
	assert.Equal(t, []string{"search_anon"}, matches(routerAPI, "GET", "/api/v1/repos/search", false, true))
	assert.True(t, dependencyProxyPattern.MatchString("/v2/u/x/manifests/latest"))
	assert.False(t, dependencyProxyPattern.MatchString("/v2/"))
	assert.Equal(t, "Owner", packagePattern.FindStringSubmatch("/api/packages/Owner/npm/x")[1])
	assert.Nil(t, packagePattern.FindStringSubmatch("/api/packages/owner"))
}

func TestCatalogLeavesCreationToServices(t *testing.T) {
	for _, p := range []string{"/api/v1/repos/o/r/issues", "/api/v1/user/repos", "/api/v1/orgs", "/api/v1/orgs/o/subgroups", "/api/v1/repos/migrate", "/api/v1/repos/o/r/pulls", "/api/v1/repos/o/r/forks", "/api/v1/repos/o/r/generate"} {
		assert.Empty(t, matches(routerAPI, "POST", p, true, true), p)
	}
	for _, p := range []string{"/o/r/issues/new", "/repo/create", "/org/create", "/repo/migrate", "/o/r/issues/3/comments"} {
		assert.Empty(t, matches(routerWeb, "POST", p, true, true), p)
	}
	list := apiActions(true, true)
	for _, a := range serviceActions {
		assert.Contains(t, list, a)
	}
	assert.NotContains(t, apiActions(true, false), "content_create", "the secondary switch still applies")
}
