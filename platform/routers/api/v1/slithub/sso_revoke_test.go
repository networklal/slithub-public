// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/modules/test"
	apiv1 "gitea.dev/routers/api/v1"
	slithub_auth "gitea.dev/services/slithub/auth"

	"github.com/stretchr/testify/assert"
)

// TestSSORevocationRoutes (contract S41 6(b), BR-IAM-06-029): credential guards, list paging and the revoked token
// refused as bearer and as Basic password.
func TestSSORevocationRoutes(t *testing.T) {
	prepareAuditDB(t)
	t.Cleanup(test.MockVariableValue(slithub_auth.AdminRequireTwoFactorForTest, func() bool { return false })) // user 1 has no second factor
	r := apiv1.Routes()
	admin := newToken(t, 1, auth_model.AccessTokenScopeAll)
	restricted := restrictedToken(t, "s41-r", 2, 1)
	assert.NotEqual(t, http.StatusOK, call(t, r, restricted.Token, http.MethodGet, "/orgs/org3/sso_revocations", "").Code, "a restricted token is refused")
	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user1", admin, http.MethodPost, "/admin/sso_revocations", `{"user":"user2","kind":"token"}`).Code,
		"a token as the Basic password is refused")
	assert.Equal(t, http.StatusUnprocessableEntity, call(t, r, admin, http.MethodPost, "/admin/sso_revocations", `{"user":"user2","all_users":true,"kind":"token"}`).Code)

	user2 := newToken(t, 2, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusOK, call(t, r, user2, http.MethodGet, "/user", "").Code)
	resp := call(t, r, admin, http.MethodPost, "/admin/sso_revocations", `{"user":"user2","kind":"token"}`)
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Body.String(), `"users":1`)
	assert.Equal(t, http.StatusUnauthorized, call(t, r, user2, http.MethodGet, "/user", "").Code, "a revoked token fails as bearer")
	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", user2, http.MethodGet, "/user", "").Code, "and as the Basic password")

	resp = call(t, r, admin, http.MethodGet, "/admin/sso_revocations?user=user2&limit=1", "")
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.NotEmpty(t, resp.Header().Get("X-Total-Count"))
	assert.Contains(t, resp.Header().Get("Link"), "rel=\"next\"")
	assert.Equal(t, http.StatusForbidden, call(t, r, newToken(t, 4, auth_model.AccessTokenScopeAll), http.MethodGet, "/admin/sso_revocations", "").Code)
}
