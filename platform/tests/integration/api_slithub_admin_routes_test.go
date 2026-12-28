// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: 0013

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/tests"

	"github.com/stretchr/testify/assert"
)

// slithubX10AdminRoutes are the admin routes of S12, S13, S15, S16, S19 and S22 (X10-35).
var slithubX10AdminRoutes = [][2]string{
	{"GET", "/api/v1/admin/credentials"},
	{"GET", "/api/v1/admin/credentials/counts"},
	{"GET", "/api/v1/admin/credentials/export"},
	{"POST", "/api/v1/admin/credentials/bulk_delete"},
	{"DELETE", "/api/v1/admin/credentials/access_token/1"},
	{"GET", "/api/v1/admin/service_accounts"},
	{"POST", "/api/v1/admin/service_accounts"},
	{"PATCH", "/api/v1/admin/service_accounts/x"},
	{"DELETE", "/api/v1/admin/service_accounts/x"},
	{"POST", "/api/v1/admin/users/user2/unlock"},
	{"POST", "/api/v1/admin/users/user2/restore_access"},
	{"POST", "/api/v1/admin/users/user2/emails/release"},
	{"GET", "/api/v1/admin/users/user2/saml_identities"},
	{"PATCH", "/api/v1/admin/users/user2/saml_identities/1"},
	{"GET", "/api/v1/admin/audit/events"},
	{"GET", "/api/v1/admin/alerts"},
}

// TestSlithubAdminRoutesNeedTwoFactor: an administrator's all token without two-factor gets 403 on every route
// (RequireAdminTwoFactor on the admin group, X10-35).
func TestSlithubAdminRoutesNeedTwoFactor(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	admin := slithubToken(t, "user1", auth_model.AccessTokenScopeAll)
	for _, r := range slithubX10AdminRoutes {
		MakeRequest(t, NewRequest(t, r[0], r[1]).AddTokenAuth(admin), http.StatusForbidden)
	}
}

// TestSlithubAdminRoutes (X4-35 remainder, contract X8b 4.17 part A): every slithub admin route refuses an
// administrator's token without read:admin/write:admin and a non-administrator's token of every scope; the F2 repository
// audit route refuses a token without read:repository.
func TestSlithubAdminRoutes(t *testing.T) {
	defer tests.PrepareTestEnv(t)()

	routes := [][2]string{
		{"GET", "/api/v1/admin/audit/streams"},
		{"POST", "/api/v1/admin/audit/streams"},
		{"GET", "/api/v1/admin/audit/streams/1"},
		{"PATCH", "/api/v1/admin/audit/streams/1"},
		{"DELETE", "/api/v1/admin/audit/streams/1"},
		{"POST", "/api/v1/admin/audit/streams/1/rotate_secret"},
		{"GET", "/api/v1/admin/audit/verify"},
		{"GET", "/api/v1/admin/group_deletions"},
		{"POST", "/api/v1/admin/groups/recreate"},
		{"GET", "/api/v1/admin/encryption_at_rest"},
		{"GET", "/api/v1/admin/erasures"},
		{"POST", "/api/v1/admin/erasures"},
		{"GET", "/api/v1/admin/ssh_host_keys"},
		{"POST", "/api/v1/admin/ssh_host_keys/rotate"},
		{"GET", "/api/v1/admin/repo_deletions"},
		{"GET", "/api/v1/admin/limits"},
		{"GET", "/api/v1/admin/users/user2/lfs"}, // slithub: BR-REPO-07-002
		{"PUT", "/api/v1/admin/users/user2/lfs"}, // slithub: BR-REPO-07-002
	}
	routes = append(routes, slithubX10AdminRoutes...)
	adminNoScope := slithubToken(t, "user1", auth_model.AccessTokenScopeReadUser, auth_model.AccessTokenScopeWriteRepository)
	nonAdmin := slithubToken(t, "user2", auth_model.AccessTokenScopeAll)
	for _, r := range routes {
		resp := MakeRequest(t, NewRequest(t, r[0], r[1]).AddTokenAuth(adminNoScope), http.StatusForbidden)
		assert.Contains(t, resp.Body.String(), "token does not have at least one of required scope(s)", r[0]+" "+r[1])
		MakeRequest(t, NewRequest(t, r[0], r[1]).AddTokenAuth(nonAdmin), http.StatusForbidden)
	}

	// the F2 repository audit route: the owner's token without read:repository
	ownerNoRepo := slithubToken(t, "user2", auth_model.AccessTokenScopeReadUser)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/repos/user2/repo1/audit/events").AddTokenAuth(ownerNoRepo), http.StatusForbidden)
}
