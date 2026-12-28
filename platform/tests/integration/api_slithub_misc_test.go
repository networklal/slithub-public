// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: BR-IAM-05-007

import (
	"net/http"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/tests"

	"github.com/stretchr/testify/require"
)

// slithubToken creates a token for the named user in the database: the web form behind getUserToken answers 303
// without an expiry date since S15 (BR-IAM-05-007), so that upstream helper returns no token here.
func slithubToken(t *testing.T, name string, scopes ...auth_model.AccessTokenScope) string {
	u, err := user_model.GetUserByName(t.Context(), name)
	require.NoError(t, err)
	scope, err := auth_model.AccessTokenScope(strings.Join(func() []string {
		out := make([]string, len(scopes))
		for i, s := range scopes {
			out[i] = string(s)
		}
		return out
	}(), ",")).Normalize()
	require.NoError(t, err)
	tok := &auth_model.AccessToken{UID: u.ID, Name: "slithub-" + t.Name() + "-" + string(scope), Scope: scope}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	return tok.Token
}

// TestSlithubLimitsInvisibleOrgMalformedBody404 (F3, contract X8b 4.17 part I): a caller who cannot see a private
// organisation gets 404, not 422, for a malformed limit body.
func TestSlithubLimitsInvisibleOrgMalformedBody404(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	token := slithubToken(t, "user4", auth_model.AccessTokenScopeWriteOrganization)
	req := NewRequestWithBody(t, "PUT", "/api/v1/orgs/privated_org/limits/repo.max_creation", strings.NewReader("{")).AddTokenAuth(token)
	req.Header.Set("Content-Type", "application/json")
	MakeRequest(t, req, http.StatusNotFound)
}
