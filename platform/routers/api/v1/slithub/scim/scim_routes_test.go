// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	apiv1 "gitea.dev/routers/api/v1"
	slithub_auth "gitea.dev/services/slithub/auth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newToken(t *testing.T, uid int64, scope auth_model.AccessTokenScope) string {
	tok := &auth_model.AccessToken{UID: uid, Name: "s24-" + string(scope), Scope: scope}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
	return tok.Token
}

func call(t *testing.T, h http.Handler, token, method, path string) *httptest.ResponseRecorder {
	return callSudo(t, h, token, method, path, "")
}

func callSudo(t *testing.T, h http.Handler, token, method, path, sudo string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(""))
	req = req.WithContext(reqctx.NewRequestContextForTest(t))
	if sudo != "" {
		req.Header.Set("Sudo", sudo)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp := httptest.NewRecorder()
	h.ServeHTTP(resp, req)
	return resp
}

// TestSCIMRoutesNeedAdmin (S24 D1): the /scim/v2 group takes the /api/v1/admin guard chain.
func TestSCIMRoutesNeedAdmin(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	// the F6 administrator guard needs a second factor of the administrator
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1, Secret: "s24-test"})) // secret-scan:fixture (dummy)
	r := apiv1.Routes()
	const cfg = "/scim/v2/ServiceProviderConfig"

	assert.Equal(t, http.StatusUnauthorized, call(t, r, "", "GET", cfg).Code)
	assert.Equal(t, http.StatusForbidden, call(t, r, newToken(t, 2, auth_model.AccessTokenScopeWriteAdmin), "GET", "/scim/v2/Users").Code, "non-admin")
	assert.Equal(t, http.StatusForbidden, call(t, r, newToken(t, 1, auth_model.AccessTokenScopeReadUser), "GET", cfg).Code, "missing scope")

	admin := newToken(t, 1, auth_model.AccessTokenScopeWriteAdmin)
	resp := call(t, r, admin, "GET", cfg)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Contains(t, resp.Header().Get("Content-Type"), "application/scim+json")
	assert.Contains(t, resp.Body.String(), "ServiceProviderConfig")
	assert.Equal(t, http.StatusOK, call(t, r, admin, "GET", "/scim/v2/Users?count=1").Code)
	resp = call(t, r, admin, "GET", "/scim/v2/Users/999999")
	assert.Equal(t, http.StatusNotFound, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule exists")
	assert.Equal(t, http.StatusBadRequest, call(t, r, admin, "GET", `/scim/v2/Users?filter=title+co+%22x%22`).Code)

	// D9: the scim_api window refuses over the limit
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitSCIMAPILimit, Value: int64(1)}})
	limited := newToken(t, 1, auth_model.AccessTokenScopeReadAdmin)
	_ = call(t, r, limited, "GET", cfg)
	assert.Equal(t, http.StatusTooManyRequests, call(t, r, limited, "GET", cfg).Code)
}

// scimBot inserts an administrator Bot (db.Insert bypasses ValidateUser), its write:admin token and the SCIM token
// row naming both; it returns the row's token.
func scimBot(t *testing.T) (*user_model.User, string) {
	ctx := t.Context()
	bot := &user_model.User{Name: "x11-scim-bot", LowerName: "x11-scim-bot", Email: "x11-scim-bot@noreply.example.org", Type: user_model.UserTypeBot, IsActive: true, IsAdmin: true}
	require.NoError(t, db.Insert(ctx, bot))
	tok := &auth_model.AccessToken{UID: bot.ID, Name: "x11-row", Scope: auth_model.AccessTokenScopeWriteAdmin}
	require.NoError(t, auth_model.NewAccessToken(ctx, tok))
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindToken, LocalID: bot.ID, TokenID: tok.ID}))
	return bot, tok.Token
}

// TestSCIMBotTwoFactorOnlyUnderSCIM (X11-24, D-83): the row's token passes /scim/v2 without a factor; outside it and
// with another token the Bot takes the administrator two-factor guard.
func TestSCIMBotTwoFactorOnlyUnderSCIM(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(slithub_auth.AdminRequireTwoFactorForTest, func() bool { return true })()
	t.Cleanup(func() { registry.Replace(nil) })
	r := apiv1.Routes()
	bot, rowToken := scimBot(t)

	assert.Equal(t, http.StatusOK, call(t, r, rowToken, "GET", "/scim/v2/ServiceProviderConfig").Code)
	resp := call(t, r, rowToken, "GET", "/admin/users")
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Equal(t, "two_factor", resp.Header().Get("X-Slithub-Auth-Required"))
	other := newToken(t, bot.ID, auth_model.AccessTokenScopeWriteAdmin)
	assert.Equal(t, http.StatusForbidden, call(t, r, other, "GET", "/scim/v2/Users").Code, "another token of the Bot")
}

// TestSCIMBotSudoRefused (X11-24, D-83): the SCIM token account cannot use Sudo; other administrators keep it.
func TestSCIMBotSudoRefused(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1, Secret: "x11-test"})) // secret-scan:fixture (dummy)
	r := apiv1.Routes()
	_, rowToken := scimBot(t)

	resp := callSudo(t, r, rowToken, "GET", "/user", "user2")
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule scim_bot")
	resp = callSudo(t, r, newToken(t, 1, auth_model.AccessTokenScopeAll), "GET", "/user", "user2")
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
}
