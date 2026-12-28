// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/tests"

	"github.com/stretchr/testify/assert"
)

// TestAPISlithubAdminPolicyTokenScope: a site administrator's token without the admin scope is refused on the S2
// admin routes (global Git hooks BR-ADMIN-03-011, custom integrations BR-ADMIN-03-042).
func TestAPISlithubAdminPolicyTokenScope(t *testing.T) {
	defer tests.PrepareTestEnv(t)()

	token := getUserToken(t, "user1", auth_model.AccessTokenScopeReadUser, auth_model.AccessTokenScopeWriteRepository)
	for _, r := range [][2]string{
		{"GET", "/api/v1/admin/git_hooks"},
		{"GET", "/api/v1/admin/git_hooks/pre-receive/x3"},
		{"PUT", "/api/v1/admin/git_hooks/pre-receive/x3"},
		{"DELETE", "/api/v1/admin/git_hooks/pre-receive/x3"},
		{"GET", "/api/v1/admin/integrations/custom"},
	} {
		resp := MakeRequest(t, NewRequest(t, r[0], r[1]).AddTokenAuth(token), http.StatusForbidden)
		assert.Contains(t, resp.Body.String(), "token does not have at least one of required scope(s)", r[0]+" "+r[1])
	}
}
