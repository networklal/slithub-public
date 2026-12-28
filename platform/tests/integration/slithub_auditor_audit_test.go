// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package integration // slithub: BR-PLANS-01-013

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/slithub/tokenscope"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/tests"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const s30ReaderRule = "audit: rule audit_reader: the instance audit log needs a site administrator or the auditor class"

func s30Token(t *testing.T, uid int64, name string, scope auth_model.AccessTokenScope) *auth_model.AccessToken {
	tok := &auth_model.AccessToken{UID: uid, Name: name, Scope: scope}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	return tok
}

// TestSlithubAuditorAuditWeb: BR-PLANS-01-013 (contract S30 section 6b): /-/audit/logs and its export admit the
// auditor class and refuse every other user, whichever credential the request carries.
func TestSlithubAuditorAuditWeb(t *testing.T) {
	defer tests.PrepareTestEnv(t)()
	defer test.MockVariableValue(&setting.Service.EnableBasicAuth, true)()
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 5, true))
	paths := []string{"/-/audit/logs", "/-/audit/logs/export?format=csv"}

	auditor := loginUser(t, "user5")
	auditor.MakeRequest(t, NewRequest(t, "GET", paths[0]), http.StatusOK)
	resp := auditor.MakeRequest(t, NewRequest(t, "GET", paths[1]), http.StatusOK)
	assert.Contains(t, resp.Header().Get("Content-Type"), "text/csv")
	auditor.MakeRequest(t, NewRequest(t, "GET", "/-/audit/logs/export?format=json"), http.StatusOK)

	plain := loginUser(t, "user4")
	plainAll := s30Token(t, 4, "s30-plain-all", auth_model.AccessTokenScopeAll)
	for _, p := range paths {
		resp = plain.MakeRequest(t, NewRequest(t, "GET", p), http.StatusForbidden)
		assert.Contains(t, resp.Body.String(), s30ReaderRule, p)
		resp = MakeRequest(t, NewRequest(t, "GET", p).AddBasicAuth("user4"), http.StatusForbidden)
		assert.Contains(t, resp.Body.String(), s30ReaderRule, p)
		resp = MakeRequest(t, NewRequest(t, "GET", p).AddTokenAuth(plainAll.Token), http.StatusForbidden)
		assert.Contains(t, resp.Body.String(), s30ReaderRule, p)
	}

	repoTok := s30Token(t, 5, "s30-aud-repo", auth_model.AccessTokenScopeReadRepository)
	resp = MakeRequest(t, NewRequest(t, "GET", paths[0]).AddTokenAuth(repoTok.Token), http.StatusForbidden)
	assert.Contains(t, resp.Body.String(), "audit: rule audit_token_scope")
	restricted := s30Token(t, 5, "s30-aud-restricted", auth_model.AccessTokenScopeAll)
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: restricted.ID, OwnerID: 5}))
	resp = MakeRequest(t, NewRequest(t, "GET", paths[0]).AddTokenAuth(restricted.Token), http.StatusForbidden)
	assert.Contains(t, resp.Body.String(), "token: rule restriction")
	publicAdmin := s30Token(t, 5, "s30-aud-public-admin", auth_model.AccessTokenScope("public-only,read:admin"))
	for _, p := range paths {
		resp = MakeRequest(t, NewRequest(t, "GET", p).AddTokenAuth(publicAdmin.Token), http.StatusForbidden)
		assert.Contains(t, resp.Body.String(), "audit: rule audit_token_scope", p)
	}

	MakeRequest(t, NewRequest(t, "GET", paths[0]).AddBasicAuth("user5"), http.StatusOK)
	resp = MakeRequest(t, NewRequest(t, "GET", paths[1]).AddBasicAuth("user5"), http.StatusSeeOther)
	assert.Contains(t, resp.Header().Get("Location"), "/user/reauth")
	resp = MakeRequest(t, NewRequest(t, "GET", paths[0]), http.StatusSeeOther)
	assert.Contains(t, resp.Header().Get("Location"), "/user/login")
}
