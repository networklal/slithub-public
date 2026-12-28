// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const publicOnlyWriteOrg = auth_model.AccessTokenScopePublicOnly + "," + auth_model.AccessTokenScopeWriteOrganization

// TestCollabRoutesScope (X8-06, X8-29 part B): token scope and public-only refusal of the S14 routes, through the
// real router. Org 3: owner user 2, team 2.
func TestCollabRoutesScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	r := apiv1.Routes()
	readOrg := newToken(t, 2, auth_model.AccessTokenScopeReadOrganization)
	readUser := newToken(t, 2, auth_model.AccessTokenScopeReadUser)
	publicOnly := newToken(t, 2, publicOnlyWriteOrg)

	// POST /orgs/{org}/owners and /orgs/{org}/all_repo_roles refuse a token without write:organization;
	// maintainers and parent writes too
	for _, c := range [][3]string{
		{"POST", "/orgs/org3/owners", `{"usernames":["user4"]}`},
		{"PUT", "/orgs/org3/all_repo_roles/user4", `{"permission":"read"}`},
		{"DELETE", "/orgs/org3/all_repo_roles/user4", ""},
		{"PUT", "/teams/2/maintainers/user4", ""},
		{"DELETE", "/teams/2/maintainers/user4", ""},
		{"PUT", "/teams/2/parent", `{"parent_id":0}`},
	} {
		resp := call(t, r, readOrg, c[0], c[1], c[2])
		assert.Equal(t, http.StatusForbidden, resp.Code, "%s %s: %s", c[0], c[1], resp.Body.String())
	}
	// read routes refuse a token without the organisation or repository scope
	for _, p := range []string{"/orgs/org3/all_repo_roles", "/teams/2/maintainers", "/teams/2/parent", "/repos/user2/repo1/access_list"} {
		resp := call(t, r, readUser, "GET", p, "")
		assert.Equal(t, http.StatusForbidden, resp.Code, "%s: %s", p, resp.Body.String())
	}
	// GET /repos/{o}/{r}/access_list answers 404 to a non-reader of a private repository
	resp := call(t, r, newToken(t, 5, auth_model.AccessTokenScopeReadRepository), "GET", "/repos/user2/repo2/access_list", "")
	assert.Equal(t, http.StatusNotFound, resp.Code, resp.Body.String())

	// the public-only token on every X8-06 route
	for _, c := range [][3]string{
		{"POST", "/orgs/org3/owners", `{"usernames":["user4"]}`},
		{"GET", "/orgs/org3/all_repo_roles", ""},
		{"PUT", "/orgs/org3/all_repo_roles/user4", `{"permission":"read"}`},
		{"GET", "/orgs/org3/audit/streams", ""},
		{"GET", "/orgs/org3/audit/streams/1", ""},
		{"PUT", "/orgs/org3/limits/org.base_permission", `{"value":"read"}`},
		{"DELETE", "/orgs/org3/limits/org.base_permission", ""},
		{"PUT", "/orgs/org3/limits/org.base_permission/lock", ""},
		{"DELETE", "/orgs/org3/limits/org.base_permission/lock", ""},
	} {
		resp := call(t, r, publicOnly, c[0], c[1], c[2])
		assert.Equal(t, http.StatusForbidden, resp.Code, "%s %s: %s", c[0], c[1], resp.Body.String())
	}
}
