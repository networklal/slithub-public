// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin // slithub: 0016

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/services/auth/source/oauth2"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestEditOAuth2WrongKey: a save of a PKCE source under a wrong SECRET_KEY keeps the stored cipher text.
func TestEditOAuth2WrongKey(t *testing.T) {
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

	src := &auth.Source{Type: auth.OAuth2, Name: "x28-edit", IsActive: true, Cfg: &oauth2.Source{
		Provider: "openidConnect", ClientID: "k", ClientSecret: "made-up-one", OpenIDConnectAutoDiscoveryURL: srv.URL, SlithubPKCE: true,
	}}
	require.NoError(t, auth.CreateSource(t.Context(), src))
	defer oauth2.RemoveProviderFromGothic(src.Name)
	stored := func() string {
		var raw string
		has, err := db.GetEngine(t.Context()).SQL("SELECT cfg FROM login_source WHERE id = ?", src.ID).Get(&raw)
		require.NoError(t, err)
		require.True(t, has)
		cfg := map[string]any{}
		require.NoError(t, json.UnmarshalHandleDoubleEncode([]byte(raw), &cfg))
		assert.Empty(t, cfg["ClientSecret"])
		v, _ := cfg["ClientSecretEncrypt"].(string)
		return v
	}
	before := stored()
	require.NotEmpty(t, before)
	defer test.MockVariableValue(&setting.SecretKey, "another-key")()

	post := func(secret string, remove bool) {
		ctx, resp := contexttest.MockContext(t, "-/admin/auths/"+strconv.FormatInt(src.ID, 10))
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
		ctx.SetPathParam("authid", strconv.FormatInt(src.ID, 10))
		web.SetForm(ctx, &forms.AuthenticationForm{
			Type: int(auth.OAuth2), Name: src.Name, IsActive: true, Oauth2Provider: "openidConnect", Oauth2Key: "k",
			Oauth2Secret: secret, OpenIDConnectAutoDiscoveryURL: srv.URL, SlithubOAuth2PKCE: true, SlithubOAuth2RemoveSecret: remove,
		})
		EditAuthSourcePost(ctx)
		assert.Equal(t, http.StatusSeeOther, resp.Code)
	}
	post("", false)
	assert.Equal(t, before, stored(), "kept")
	post("", true)
	assert.Empty(t, stored(), "removed")
	post("made-up-two", false)
	got := stored()
	assert.True(t, strings.HasPrefix(got, "slenc1:"))
	assert.NotContains(t, got, "made-up-two")
}
