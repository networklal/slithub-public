// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/tests"
)

// TestAPISlithubRateLimitRefusals covers the guards of GET /api/v1/rate_limit (BR-PLANS-06-005 #3, contract 4.2 #3).
func TestAPISlithubRateLimitRefusals(t *testing.T) {
	defer tests.PrepareTestEnv(t)()

	MakeRequest(t, NewRequest(t, "GET", "/api/v1/rate_limit"), http.StatusUnauthorized)

	repoOnly := getUserToken(t, "user2", auth_model.AccessTokenScopeReadRepository)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/rate_limit").AddTokenAuth(repoOnly), http.StatusForbidden)

	readUser := getUserToken(t, "user2", auth_model.AccessTokenScopeReadUser)
	MakeRequest(t, NewRequest(t, "GET", "/api/v1/rate_limit").AddTokenAuth(readUser), http.StatusOK)
}
