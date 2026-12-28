// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package oidcpkce holds the slithub OpenID Connect logic of contract S45 (BR-IAM-02-040): discovery from the bare
// issuer, a per-source PKCE (RFC 7636, S256) wrapper around the goth OpenID Connect provider, and the client-secret
// rule of the source forms. It never imports services/auth.
package oidcpkce

import (
	"fmt"
	"net/url"
	"strings"

	"gitea.dev/modules/json"
	"gitea.dev/modules/util"

	"github.com/markbates/goth"
	"github.com/markbates/goth/providers/openidConnect"
	"golang.org/x/oauth2"
)

const wellKnownPath = "/.well-known/openid-configuration"

// DiscoveryURL answers the discovery document URL of u: u itself when its path already ends in the well-known path,
// else the issuer with the well-known path appended (OpenID Connect Discovery 1.0 section 4; contract S45 D4).
func DiscoveryURL(u string) string {
	if p, err := url.Parse(u); err == nil && strings.HasSuffix(p.Path, wellKnownPath) {
		return u
	}
	return strings.TrimSuffix(u, "/") + wellKnownPath
}

// Provider wraps the goth OpenID Connect provider and adds a per-request PKCE challenge (contract S45 D5).
type Provider struct {
	*openidConnect.Provider
}

// Wrap returns p itself when on is false, else p wrapped with PKCE.
func Wrap(p *openidConnect.Provider, on bool) goth.Provider {
	if !on {
		return p
	}
	return &Provider{Provider: p}
}

// Unwrap returns the inner provider of a PKCE wrapper, else p.
func Unwrap(p goth.Provider) goth.Provider {
	if w, ok := p.(*Provider); ok {
		return w.Provider
	}
	return p
}

// BeginAuth adds code_challenge and code_challenge_method=S256 to the authorisation URL; the verifier stays in the
// session, which the gothic store keeps server-side.
func (p *Provider) BeginAuth(state string) (goth.Session, error) {
	s, err := p.Provider.BeginAuth(state)
	if err != nil {
		return nil, err
	}
	inner, err := innerSession(s)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(inner.AuthURL)
	if err != nil {
		return nil, err
	}
	v := oauth2.GenerateVerifier()
	q := u.Query()
	q.Set("code_challenge", oauth2.S256ChallengeFromVerifier(v))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	inner.AuthURL = u.String()
	return &Session{Inner: inner, Verifier: v}, nil
}

func innerSession(s goth.Session) (*openidConnect.Session, error) {
	inner, ok := s.(*openidConnect.Session)
	if !ok {
		return nil, fmt.Errorf("oidcpkce: unexpected session type %T", s)
	}
	return inner, nil
}

// UnmarshalSession decodes the session that Session.Marshal wrote.
func (p *Provider) UnmarshalSession(data string) (goth.Session, error) {
	s := &Session{}
	err := json.Unmarshal([]byte(data), s)
	if s.Inner == nil {
		s.Inner = &openidConnect.Session{}
	}
	return s, err
}

// FetchUser reads the user with the inner session.
func (p *Provider) FetchUser(s goth.Session) (goth.User, error) {
	if w, ok := s.(*Session); ok {
		return p.Provider.FetchUser(w.Inner)
	}
	return p.Provider.FetchUser(s)
}

// Session is the inner OpenID Connect session plus the PKCE verifier.
type Session struct {
	Inner    *openidConnect.Session `json:"inner"`
	Verifier string                 `json:"verifier"`
}

// GetAuthURL returns the authorisation URL with the challenge.
func (s *Session) GetAuthURL() (string, error) {
	return s.Inner.GetAuthURL()
}

// Marshal writes {"inner": ..., "verifier": ...}.
func (s *Session) Marshal() string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Authorize exchanges the code and sends the verifier (goth passes the code_verifier parameter to the exchange).
func (s *Session) Authorize(p goth.Provider, params goth.Params) (string, error) {
	return s.Inner.Authorize(Unwrap(p), verifierParams{Params: params, verifier: s.Verifier})
}

type verifierParams struct {
	goth.Params
	verifier string
}

func (v verifierParams) Get(key string) string {
	if key == "code_verifier" {
		return v.verifier
	}
	return v.Params.Get(key)
}

// CheckSecret refuses an empty client secret unless PKCE is on for an OpenID Connect or AWS Cognito provider
// (contract S45 D7, rule secret).
func CheckSecret(provider, secret string, pkce bool) error {
	if secret != "" || (pkce && (provider == "openidConnect" || provider == "aws-cognito")) {
		return nil
	}
	return util.NewInvalidArgumentErrorf("client_secret: rule secret: a client secret is required unless PKCE is on for an OpenID Connect provider")
}

// KeptSecret gives the secret to store on an edit (contract S45 D8): the typed value, else "" when remove is ticked,
// else the stored secret.
func KeptSecret(typed, stored string, remove bool) string {
	switch {
	case typed != "":
		return typed
	case remove:
		return ""
	}
	return stored
}
