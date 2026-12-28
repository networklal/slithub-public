// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oidcpkce

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"gitea.dev/modules/json"

	"github.com/markbates/goth"
	"github.com/markbates/goth/providers/openidConnect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// tokenRequest is what the fake token endpoint received.
type tokenRequest struct {
	form             url.Values
	basicID, basicPW string
	basicOK          bool
}

// fakeIssuer serves a discovery document and a token endpoint; got holds the last token request.
func fakeIssuer(t *testing.T) (*httptest.Server, func() tokenRequest) {
	var mu sync.Mutex
	var got tokenRequest
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 srv.URL,
			"authorization_endpoint": srv.URL + "/auth",
			"token_endpoint":         srv.URL + "/token",
			"userinfo_endpoint":      srv.URL + "/userinfo",
			"end_session_endpoint":   srv.URL + "/logout",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		got.form = r.PostForm
		got.basicID, got.basicPW, got.basicOK = r.BasicAuth()
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"bearer","expires_in":3600}`))
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, func() tokenRequest { mu.Lock(); defer mu.Unlock(); return got }
}

func newProvider(t *testing.T, issuer, secret string) *openidConnect.Provider {
	p, err := openidConnect.New("client-a", secret, "http://localhost/callback", DiscoveryURL(issuer), "openid")
	require.NoError(t, err)
	return p
}

func TestDiscoveryURL(t *testing.T) {
	assert.Equal(t, "https://idp.test/dex/.well-known/openid-configuration", DiscoveryURL("https://idp.test/dex"))
	assert.Equal(t, "https://idp.test/dex/.well-known/openid-configuration", DiscoveryURL("https://idp.test/dex/"))
	full := "https://idp.test/dex/.well-known/openid-configuration"
	assert.Equal(t, full, DiscoveryURL(full))
}

// otherSession satisfies goth.Session without using an OIDC session.
type otherSession struct{ goth.Session }

func TestBeginAuthOtherSessionTypeIsError(t *testing.T) {
	session, err := innerSession(&otherSession{})
	require.ErrorContains(t, err, "oidcpkce: unexpected session type *oidcpkce.otherSession")
	assert.Nil(t, session)

	want := &openidConnect.Session{}
	session, err = innerSession(want)
	require.NoError(t, err)
	assert.Same(t, want, session)
}

func TestBeginAuthAddsS256Challenge(t *testing.T) {
	srv, _ := fakeIssuer(t)
	p := Wrap(newProvider(t, srv.URL, ""), true)
	s, err := p.BeginAuth("state-1")
	require.NoError(t, err)
	ws := s.(*Session)
	au, err := s.GetAuthURL()
	require.NoError(t, err)
	u, err := url.Parse(au)
	require.NoError(t, err)
	q := u.Query()
	assert.NotEmpty(t, ws.Verifier)
	assert.Equal(t, oauth2.S256ChallengeFromVerifier(ws.Verifier), q.Get("code_challenge"))
	assert.Equal(t, "S256", q.Get("code_challenge_method"))
	assert.Equal(t, "state-1", q.Get("state"))

	plain := Wrap(newProvider(t, srv.URL, "s"), false)
	ps, err := plain.BeginAuth("state-2")
	require.NoError(t, err)
	pu, _ := ps.GetAuthURL()
	assert.NotContains(t, pu, "code_challenge")
}

func TestAuthorizeSendsVerifier(t *testing.T) {
	srv, got := fakeIssuer(t)
	p := Wrap(newProvider(t, srv.URL, ""), true)
	s, err := p.BeginAuth("state")
	require.NoError(t, err)
	_, err = s.Authorize(p, url.Values{"code": {"c1"}})
	require.NoError(t, err)
	r := got()
	assert.Equal(t, s.(*Session).Verifier, r.form.Get("code_verifier"))
	assert.Empty(t, r.form.Get("client_secret"))
	if r.basicOK {
		assert.Equal(t, "client-a", r.basicID)
		assert.Empty(t, r.basicPW)
	} else {
		assert.Equal(t, "client-a", r.form.Get("client_id"))
	}
}

func TestSessionRoundTrip(t *testing.T) {
	srv, _ := fakeIssuer(t)
	p := Wrap(newProvider(t, srv.URL, ""), true)
	s, err := p.BeginAuth("state")
	require.NoError(t, err)
	back, err := p.UnmarshalSession(s.Marshal())
	require.NoError(t, err)
	a1, _ := s.GetAuthURL()
	a2, _ := back.GetAuthURL()
	assert.Equal(t, a1, a2)
	assert.Equal(t, s.(*Session).Verifier, back.(*Session).Verifier)
}

func TestSecretRequiredUnlessPKCE(t *testing.T) {
	for _, c := range []struct {
		provider string
		pkce, ok bool
	}{
		{"github", false, false}, {"github", true, false}, {"openidConnect", false, false},
		{"openidConnect", true, true}, {"aws-cognito", true, true},
	} {
		err := CheckSecret(c.provider, "", c.pkce)
		if c.ok {
			assert.NoError(t, err, c.provider)
		} else {
			assert.ErrorContains(t, err, "rule secret", c.provider)
		}
	}
	assert.NoError(t, CheckSecret("github", "s", false))
}

func TestKeptSecret(t *testing.T) {
	assert.Equal(t, "new", KeptSecret("new", "old", true))
	assert.Equal(t, "", KeptSecret("", "old", true))
	assert.Equal(t, "old", KeptSecret("", "old", false))
}

func TestUnwrap(t *testing.T) {
	srv, _ := fakeIssuer(t)
	inner := newProvider(t, srv.URL, "s")
	var wrapped goth.Provider = Wrap(inner, true)
	assert.Same(t, inner, Unwrap(wrapped))
	assert.Same(t, inner, Unwrap(inner))
	assert.Equal(t, inner.Name(), wrapped.Name())
}
