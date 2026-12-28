// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-API-04-009

import (
	"net/http"
	"net/url"
	"testing"

	"gitea.dev/models/auth"
	slithub_oauthtoken_model "gitea.dev/models/slithub/oauthtoken"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/session"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"
	"gitea.dev/services/oauth2_provider"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// appWithScopes restricts OAuth application 1 to scopes and removes the list after the test.
func appWithScopes(t *testing.T, scopes ...string) *auth.OAuth2Application {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_oauthtoken_model.SetAppScopes(t.Context(), 1, scopes, 1))
	t.Cleanup(func() { _ = slithub_oauthtoken_model.SetAppScopes(t.Context(), 1, nil, 1) })
	return unittest.AssertExistsAndLoadBean(t, &auth.OAuth2Application{ID: 1})
}

func redirectError(t *testing.T, location string) string {
	t.Helper()
	u, err := url.Parse(location)
	require.NoError(t, err)
	return u.Query().Get("error")
}

func TestSlithubGrantRefusesScopeOutsideApp(t *testing.T) {
	t.Run("BR-API-04-009 #8 a consent POST with a scope outside the app list is refused", func(t *testing.T) {
		app := appWithScopes(t, "read:user")
		doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		grant := func(scope string) string {
			sess := session.NewMockMemStore("x10b-grant")
			ctx, resp := contexttest.MockContext(t, "/login/oauth/grant", contexttest.MockContextOption{SessionStore: sess})
			ctx.Doer = doer
			// the session as the authorize step sets it
			require.NoError(t, sess.Set("client_id", app.ClientID))
			require.NoError(t, sess.Set("state", "st"))
			require.NoError(t, sess.Set("redirect_uri", app.RedirectURIs[0]))
			web.SetForm(ctx, &forms.GrantApplicationForm{ClientID: app.ClientID, Granted: true, RedirectURI: app.RedirectURIs[0], State: "st", Scope: scope})
			GrantApplicationOAuth(ctx)
			require.Equal(t, http.StatusSeeOther, resp.Code)
			return resp.Header().Get("Location")
		}
		assert.Equal(t, "invalid_scope", redirectError(t, grant("write:repository")))
		g, err := app.GetGrantByUserID(t.Context(), doer.ID)
		require.NoError(t, err)
		assert.Nil(t, g, "no grant created")

		assert.Empty(t, redirectError(t, grant("read:user")))
		g, err = app.GetGrantByUserID(t.Context(), doer.ID)
		require.NoError(t, err)
		require.NotNil(t, g)
		assert.Equal(t, "read:user", g.Scope)
	})
}

func TestSlithubAuthorizeRefusesScopeOutsideApp(t *testing.T) {
	app := appWithScopes(t, "read:user")
	ctx, resp := contexttest.MockContext(t, "/login/oauth/authorize", contexttest.MockContextOption{SessionStore: session.NewMockMemStore("x10b-authorize")})
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	web.SetForm(ctx, &forms.AuthorizationForm{ResponseType: "code", ClientID: app.ClientID, RedirectURI: app.RedirectURIs[0], State: "st", Scope: "write:repository"})
	AuthorizeOAuth(ctx)
	require.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Equal(t, "invalid_scope", redirectError(t, resp.Header().Get("Location")))
}

func TestSlithubTokenRefusesQuerySecret(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	signingKey, err := oauth2_provider.CreateJWTSigningKey("HS256", make([]byte, 32))
	require.NoError(t, err)
	defer test.MockVariableValue(&oauth2_provider.DefaultSigningKey, signingKey)()
	refused := func(t *testing.T, call func(path string) []byte, path string) {
		var e oauth2_provider.AccessTokenError
		require.NoError(t, json.Unmarshal(call(path), &e))
		assert.Equal(t, oauth2_provider.AccessTokenErrorCodeInvalidRequest, e.ErrorCode)
		assert.Contains(t, e.ErrorDescription, "rule client_auth")
	}
	token := func(path string) []byte {
		ctx, resp := contexttest.MockContext(t, "POST "+path)
		web.SetForm(ctx, &forms.AccessTokenForm{GrantType: "authorization_code", ClientID: "x"})
		AccessTokenOAuth(ctx)
		assert.Equal(t, http.StatusBadRequest, resp.Code)
		return resp.Body.Bytes()
	}
	t.Run("BR-API-04-011 #3 a client_secret in the query string of the token endpoint is refused", func(t *testing.T) {
		refused(t, token, "/login/oauth/access_token?client_secret=abc")
		refused(t, token, "/login/oauth/access_token?code_verifier=abc")
		var e oauth2_provider.AccessTokenError
		require.NoError(t, json.Unmarshal(token("/login/oauth/access_token"), &e))
		assert.NotContains(t, e.ErrorDescription, "rule client_auth", "the body form runs the upstream checks")
	})
	t.Run("BR-API-04-013 #5 a client_secret in the query string of the introspection endpoint is refused", func(t *testing.T) {
		refused(t, func(path string) []byte {
			ctx, resp := contexttest.MockContext(t, "POST "+path)
			web.SetForm(ctx, &forms.IntrospectTokenForm{Token: "invalid"})
			IntrospectOAuth(ctx)
			assert.Equal(t, http.StatusBadRequest, resp.Code)
			return resp.Body.Bytes()
		}, "/login/oauth/introspect?client_secret=abc")
	})
}
