// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/slithub/tokenscope"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCredentialRoutesRefuseTokenAsPassword: contract X13b 4.13 (X13-38, A-145 item 1): every route that returns or
// changes a credential refuses a Basic login whose password is an access token with 401 and writes nothing; the
// password passes.
func TestCredentialRoutesRefuseTokenAsPassword(t *testing.T) {
	prepareAppRoutes(t)
	ctx := t.Context()
	r := apiv1.Routes()
	tok := newToken(t, 2, auth_model.AccessTokenScopeAll)
	pat := &auth_model.AccessToken{UID: 2, Name: "x13b-pat", Scope: auth_model.AccessTokenScopeAll}
	require.NoError(t, auth_model.NewAccessToken(ctx, pat))
	exp := `"expires_at":"` + time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339) + `"`
	routes := []struct{ method, path, body string }{
		{http.MethodPost, "/users/user2/tokens", `{"name":"x13b-ut","scopes":["read:user"],` + exp + `}`},
		{http.MethodPost, "/repos/user2/repo1/access_tokens", `{"name":"x13b-rp","role":"reporter",` + exp + `}`},
		{http.MethodPost, "/orgs/org3/service_accounts/x13b-sa/tokens", `{"name":"x13b-sa","scopes":["read:repository"],` + exp + `}`},
		{http.MethodPost, "/orgs/org3/access_tokens", `{"name":"x13b-gp","role":"reporter",` + exp + `}`},
		{http.MethodPut, "/orgs/org3/sso_authorizations", `{"kind":"token","credential_id":` + strconv.FormatInt(pat.ID, 10) + `}`},
		{http.MethodDelete, "/orgs/org3/sso_authorizations/token/" + strconv.FormatInt(pat.ID, 10), ""},
		// contract X16 4.8 (X16-05, A-145 (1)): the key, OAuth2-application and GPG-key groups
		{http.MethodPost, "/user/keys", `{"title":"x16-key","key":"not a key"}`},
		{http.MethodPost, "/user/applications/oauth2", `{"name":"x16-app","redirect_uris":["https://example.com/cb"]}`},
		{http.MethodPost, "/user/gpg_keys", `{"armored_public_key":"not a key"}`},
	}
	count := func() [6]int64 {
		var out [6]int64
		var err error
		out[0], err = db.GetEngine(ctx).Count(new(auth_model.AccessToken))
		require.NoError(t, err)
		out[1], err = db.GetEngine(ctx).Count(new(tokenscope.ResourceToken))
		require.NoError(t, err)
		out[2], err = db.GetEngine(ctx).Count(new(ssoenforce.Authorization))
		require.NoError(t, err)
		out[3], err = db.GetEngine(ctx).Count(new(asymkey_model.PublicKey))
		require.NoError(t, err)
		out[4], err = db.GetEngine(ctx).Count(new(asymkey_model.GPGKey))
		require.NoError(t, err)
		out[5], err = db.GetEngine(ctx).Count(new(auth_model.OAuth2Application))
		require.NoError(t, err)
		return out
	}
	before := count()
	for _, rt := range routes {
		assert.Equal(t, http.StatusUnauthorized, callBasic(t, r, "user2", tok, rt.method, rt.path, rt.body).Code, "%s %s", rt.method, rt.path)
	}
	assert.Equal(t, before, count(), "no row written")

	resp := callBasic(t, r, "user2", "password", routes[0].method, routes[0].path, routes[0].body)
	assert.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	for _, rt := range routes[1:] {
		assert.NotEqual(t, http.StatusUnauthorized, callBasic(t, r, "user2", "password", rt.method, rt.path, rt.body).Code, "%s %s", rt.method, rt.path)
	}
	for _, rt := range routes[len(routes)-3:] { // X16 4.8: a token in the token header stays allowed
		assert.NotEqual(t, http.StatusUnauthorized, call(t, r, tok, rt.method, rt.path, strings.Replace(rt.body, "x16-app", "x16-app2", 1)).Code, "token header %s %s", rt.method, rt.path)
	}
}
