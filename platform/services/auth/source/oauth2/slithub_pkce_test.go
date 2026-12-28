// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauth2 // slithub: BR-IAM-02-040

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/modules/json"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	slithub_oidcpkce "gitea.dev/services/slithub/oidcpkce"

	"github.com/markbates/goth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// pkceIssuer serves a discovery document and a token endpoint at a bare issuer URL; form gives the last token request.
func pkceIssuer(t *testing.T) (*httptest.Server, func() url.Values) {
	var mu sync.Mutex
	var form url.Values
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth", "token_endpoint": srv.URL + "/token",
			"userinfo_endpoint": srv.URL + "/userinfo", "end_session_endpoint": srv.URL + "/logout",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		form = r.PostForm
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"bearer","expires_in":3600}`))
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestOAuth2.Key(), Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	return srv, func() url.Values { mu.Lock(); defer mu.Unlock(); return form }
}

func pkceSource(issuer string, pkce bool) *Source {
	return &Source{
		Provider: "openidConnect", ClientID: "client-a", OpenIDConnectAutoDiscoveryURL: issuer, SlithubPKCE: pkce,
		ConfigBase: auth.ConfigBase{AuthSource: &auth.Source{ID: 45, Type: auth.OAuth2, Name: "s45-pkce", IsActive: true}},
	}
}

func TestDiscoveryURLFromIssuer(t *testing.T) {
	srv, _ := pkceIssuer(t)
	p, err := createProvider("s45-issuer", pkceSource(srv.URL, false))
	require.NoError(t, err)
	s, err := p.BeginAuth("st")
	require.NoError(t, err)
	au, _ := s.GetAuthURL()
	assert.Contains(t, au, srv.URL+"/auth")
	assert.NotContains(t, au, "code_challenge")
}

func TestPKCEAuthURLCarriesS256Challenge(t *testing.T) {
	srv, _ := pkceIssuer(t)
	p, err := createProvider("s45-pkce", pkceSource(srv.URL, true))
	require.NoError(t, err)
	assert.Equal(t, "s45-pkce", p.Name())
	s, err := p.BeginAuth("st")
	require.NoError(t, err)
	au, _ := s.GetAuthURL()
	u, err := url.Parse(au)
	require.NoError(t, err)
	assert.Equal(t, oauth2.S256ChallengeFromVerifier(s.(*slithub_oidcpkce.Session).Verifier), u.Query().Get("code_challenge"))
	assert.Equal(t, "S256", u.Query().Get("code_challenge_method"))
}

func TestPKCEExchangeSendsVerifier(t *testing.T) {
	srv, form := pkceIssuer(t)
	p, err := createProvider("s45-pkce", pkceSource(srv.URL, true))
	require.NoError(t, err)
	s, err := p.BeginAuth("st")
	require.NoError(t, err)
	_, err = s.Authorize(p, url.Values{"code": {"c1"}})
	require.NoError(t, err)
	assert.Equal(t, s.(*slithub_oidcpkce.Session).Verifier, form().Get("code_verifier"))
	assert.Empty(t, form().Get("client_secret"))
}

func TestPKCESessionRoundTrip(t *testing.T) {
	srv, _ := pkceIssuer(t)
	source := pkceSource(srv.URL, true)
	t.Cleanup(func() { RemoveProviderFromGothic(source.AuthSource.Name) })
	require.NoError(t, RegisterProviderWithGothic(source.AuthSource.Name, source))
	p, err := goth.GetProvider(source.AuthSource.Name)
	require.NoError(t, err)
	s, err := p.BeginAuth("st")
	require.NoError(t, err)
	back, err := p.UnmarshalSession(s.Marshal())
	require.NoError(t, err)
	assert.Equal(t, s.(*slithub_oidcpkce.Session).Verifier, back.(*slithub_oidcpkce.Session).Verifier)
	// GetOIDCEndSessionEndpoint answers through the wrapper.
	assert.Equal(t, srv.URL+"/logout", GetOIDCEndSessionEndpoint(source.AuthSource.Name))
}
