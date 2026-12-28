// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/tokenscope"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	apiv1 "gitea.dev/routers/api/v1"
	slithub_auditview "gitea.dev/services/slithub/auditview"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func s30Token(t *testing.T, uid int64, name string, scope auth_model.AccessTokenScope) *auth_model.AccessToken {
	tok := &auth_model.AccessToken{UID: uid, Name: name, Scope: scope}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	return tok
}

// TestAuditorAuditRoutes (contract S30 section 6b, BR-PLANS-01-013): GET /audit/events admits site administrators and
// the auditor class with basic auth or a token holding the admin category, and refuses everybody else.
func TestAuditorAuditRoutes(t *testing.T) {
	prepareAuditDB(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.EnableBasicAuth, true))
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 5, true))
	r := apiv1.Routes()
	const path = "/audit/events"

	assert.Equal(t, http.StatusOK, callBasic(t, r, "user5", "password", http.MethodGet, path, "").Code, "auditor basic")
	assert.Equal(t, http.StatusOK, call(t, r, s30Token(t, 5, "s30-all", auth_model.AccessTokenScopeAll).Token, http.MethodGet, path, "").Code, "auditor all token")
	assert.Equal(t, http.StatusForbidden, call(t, r, s30Token(t, 5, "s30-repo", auth_model.AccessTokenScopeReadRepository).Token, http.MethodGet, path, "").Code, "auditor read:repository token")
	assert.Equal(t, http.StatusForbidden, callBasic(t, r, "user5", "password", http.MethodGet, "/admin/audit/events", "").Code, "auditor on the admin path")

	for name, resp := range map[string]int{
		"plain basic":     callBasic(t, r, "user4", "password", http.MethodGet, path, "").Code,
		"plain all token": call(t, r, s30Token(t, 4, "s30-plain", auth_model.AccessTokenScopeAll).Token, http.MethodGet, path, "").Code,
	} {
		assert.Equal(t, http.StatusForbidden, resp, name)
	}
	resp := callBasic(t, r, "user4", "password", http.MethodGet, path, "")
	var body struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	assert.Equal(t, slithub_auditview.InstanceReaderRule, body.Message)

	adminTok := s30Token(t, 1, "s30-admin", auth_model.AccessTokenScopeReadAdmin).Token
	assert.Equal(t, http.StatusForbidden, call(t, r, adminTok, http.MethodGet, path, "").Code, "administrator without a second factor (D10)")
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1})) // the F6 administrator guard passes
	assert.Equal(t, http.StatusOK, call(t, r, adminTok, http.MethodGet, path, "").Code, "administrator read:admin")

	restricted := s30Token(t, 5, "s30-restricted", auth_model.AccessTokenScopeAll)
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: restricted.ID, OwnerID: 5}))
	resp = call(t, r, restricted.Token, http.MethodGet, path, "")
	assert.Equal(t, http.StatusForbidden, resp.Code, "restricted token")
	assert.Contains(t, resp.Body.String(), "token: rule restriction")
}
