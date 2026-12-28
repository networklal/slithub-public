// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin // slithub: BR-IAM-02-040

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web"
	"gitea.dev/services/auth/source/oauth2"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEditOAuthKeepsStoredSecret: an empty secret field keeps the stored secret, the remove box with PKCE off is
// refused and changes nothing, with PKCE on it clears the secret, and the edit template never prints the stored
// secret (contract S45 D7, D8).
func TestEditOAuthKeepsStoredSecret(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth", "token_endpoint": srv.URL + "/token",
			"userinfo_endpoint": srv.URL + "/userinfo",
		})
	}))
	defer srv.Close()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestOAuth2.Key(), Value: true}})
	defer registry.Replace(nil)

	const stored = "s45-stored-secret"
	src := &auth.Source{Type: auth.OAuth2, Name: "s45-edit", IsActive: true, Cfg: &oauth2.Source{
		Provider: "openidConnect", ClientID: "k", ClientSecret: stored, OpenIDConnectAutoDiscoveryURL: srv.URL,
	}}
	require.NoError(t, auth.CreateSource(t.Context(), src))
	defer oauth2.RemoveProviderFromGothic(src.Name)

	post := func(secret string, pkce, remove bool) int {
		ctx, resp := contexttest.MockContext(t, "-/admin/auths/"+strconv.FormatInt(src.ID, 10))
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
		ctx.SetPathParam("authid", strconv.FormatInt(src.ID, 10))
		web.SetForm(ctx, &forms.AuthenticationForm{
			Type: int(auth.OAuth2), Name: src.Name, IsActive: true, Oauth2Provider: "openidConnect", Oauth2Key: "k",
			Oauth2Secret: secret, OpenIDConnectAutoDiscoveryURL: srv.URL, SlithubOAuth2PKCE: pkce, SlithubOAuth2RemoveSecret: remove,
		})
		EditAuthSourcePost(ctx)
		return resp.Code
	}
	secretNow := func() *oauth2.Source {
		s, err := auth.GetSourceByID(t.Context(), src.ID)
		require.NoError(t, err)
		return s.Cfg.(*oauth2.Source)
	}

	assert.Equal(t, http.StatusSeeOther, post("", false, false))
	assert.Equal(t, stored, secretNow().ClientSecret)

	assert.Equal(t, http.StatusOK, post("", false, true))
	assert.Equal(t, stored, secretNow().ClientSecret)
	assert.False(t, secretNow().SlithubPKCE)

	assert.Equal(t, http.StatusSeeOther, post("", true, true))
	assert.Empty(t, secretNow().ClientSecret)
	assert.True(t, secretNow().SlithubPKCE)

	tmpl, err := os.ReadFile("../../../templates/admin/auth/edit.tmpl")
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(tmpl), `value="{{$cfg.ClientSecret}}"`))
	assert.Contains(t, string(tmpl), `name="oauth2_secret" type="password" value=""`)
}
