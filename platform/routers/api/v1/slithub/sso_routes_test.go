// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	apiv1 "gitea.dev/routers/api/v1"
	slithub_auth "gitea.dev/services/slithub/auth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSSOEnforcementPutNeedsBasicAuth (contract X13 4.6): only Basic with the account password changes enforcement.
func TestSSOEnforcementPutNeedsBasicAuth(t *testing.T) {
	prepareAuditDB(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.EnableBasicAuth, true))
	t.Cleanup(slithub_ssoenforce_model.ResetCache)
	t.Cleanup(test.MockVariableValue(slithub_auth.AdminRequireTwoFactorForTest, func() bool { return false })) // user 1 has no second factor
	r := apiv1.Routes()
	body := `{"enforced":false}`

	tok2 := newToken(t, 2, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusUnauthorized, call(t, r, tok2, http.MethodPut, "/orgs/org3/sso_enforcement", body).Code, "BR-IAM-03-007 a token header")
	assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", tok2, http.MethodPut, "/orgs/org3/sso_enforcement", body).Code, "a token as the Basic password")
	resp := callBasic(t, r, "user2", "password", http.MethodPut, "/orgs/org3/sso_enforcement", body)
	assert.Equal(t, http.StatusOK, resp.Code, "the password: %s", resp.Body.String())
	assert.Equal(t, http.StatusUnprocessableEntity, callBasic(t, r, "user2", "password", http.MethodPut, "/orgs/org3/sso_enforcement", `{}`).Code, "enforced is required")

	tok1 := newToken(t, 1, auth_model.AccessTokenScopeAll)
	assert.Equal(t, http.StatusUnauthorized, call(t, r, tok1, http.MethodPut, "/admin/sso_enforcement", body).Code, "BR-IAM-03-007 instance: a token header")
	resp = callBasic(t, r, "user1", "password", http.MethodPut, "/admin/sso_enforcement", body)
	assert.Equal(t, http.StatusOK, resp.Code, "instance: the password: %s", resp.Body.String())
}

// TestListSSOAuthorizationsPaged (contract X13 4.16): the list pages in SQL with X-Total-Count and Link.
func TestListSSOAuthorizationsPaged(t *testing.T) {
	prepareAuditDB(t)
	ctx := t.Context()
	r := apiv1.Routes()
	for i, owner := range []int64{3, 3, 3, 6} {
		_, err := slithub_ssoenforce_model.InsertAuthorization(ctx, &slithub_ssoenforce_model.Authorization{OwnerID: owner, UserID: 2, Kind: slithub_ssoenforce_model.KindToken, CredentialID: int64(9500 + i), CreatedBy: 2})
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		for _, owner := range []int64{3, 6} {
			_, _ = slithub_ssoenforce_model.DeleteUserAuthorizations(context.Background(), 2, owner)
		}
	})
	resp := call(t, r, newToken(t, 2, auth_model.AccessTokenScopeAll), http.MethodGet, "/orgs/org3/sso_authorizations?page=2&limit=2", "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var items []map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &items))
	assert.Len(t, items, 1, "BR-IAM-03-008 page 2 of 3 with limit 2")
	assert.Equal(t, "3", resp.Header().Get("X-Total-Count"))
	assert.NotEmpty(t, resp.Header().Get("Link"))
}
