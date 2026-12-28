// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package importoauth holds the OAuth authorisation of one import from the configured GitHub-family host. Its pending
// state and its grant live in the user's own web session (contract W18-MIG01b 4.2).
package importoauth // slithub: BR-MIG-01-007

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"gitea.dev/modules/json"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"

	"golang.org/x/oauth2"
)

const (
	// internal robustness constants (A-50)
	stateLife = 10 * time.Minute // time to answer the host's consent page
	grantLife = 60 * time.Minute // time to start the one import
)

var now = time.Now // a variable for the tests

// Session is the part of the web session that the flow uses.
type Session interface {
	Get(any) any
	Set(any, any) error
	Delete(any) error
}

type pending struct {
	State, Verifier       string
	DoerID, OrgID, Issued int64
}

type grant struct {
	DoerID      int64
	Host, Token string // Host is scheme://host of the issuer, Token is encrypted
	Issued      int64
}

// Configured reports whether the administrator configured the OAuth application.
func Configured() bool { return setting.Migrations.SlithubGithubOAuthURL != "" }

// Host is the host name, with a port if any, of the configured host.
func Host() string {
	u, err := url.Parse(setting.Migrations.SlithubGithubOAuthURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// origin is scheme, host and port of an http(s) address without user info, or "".
func origin(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.User != nil || u.Hostname() == "" {
		return ""
	}
	scheme, port := strings.ToLower(u.Scheme), u.Port()
	switch {
	case scheme != "http" && scheme != "https":
		return ""
	case port != "":
	case scheme == "http":
		port = "80"
	default:
		port = "443"
	}
	return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

func load(sess Session, key string, v any) bool {
	s, ok := sess.Get(key).(string)
	return ok && json.Unmarshal([]byte(s), v) == nil
}

func store(sess Session, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return sess.Set(key, string(b))
}

func fresh(issued int64, life time.Duration) bool {
	age := now().Sub(time.Unix(issued, 0))
	return age >= -time.Minute && age < life
}

func validGrant(sess Session, doerID int64) (grant, bool) {
	var g grant
	if !load(sess, session.KeySlithubGithubOAuthGrant, &g) {
		return g, false
	}
	ok := Configured() && g.DoerID == doerID && fresh(g.Issued, grantLife) && g.Host == origin(setting.Migrations.SlithubGithubOAuthURL)
	if !ok { // a token that cannot be used any more is not kept
		Clear(sess)
	}
	return g, ok
}

// Granted reports whether a valid authorisation of this doer exists.
func Granted(sess Session, doerID int64) bool {
	_, ok := validGrant(sess, doerID)
	return ok
}

// Clear removes the grant.
func Clear(sess Session) { _ = sess.Delete(session.KeySlithubGithubOAuthGrant) }

// Abandon removes the pending state and returns the organisation it was started for, 0 if there was none.
func Abandon(sess Session, doerID int64) int64 {
	var p pending
	ok := load(sess, session.KeySlithubGithubOAuthState, &p)
	_ = sess.Delete(session.KeySlithubGithubOAuthState)
	if !ok || p.DoerID != doerID {
		return 0
	}
	return p.OrgID
}

func config() *oauth2.Config {
	base := setting.Migrations.SlithubGithubOAuthURL
	return &oauth2.Config{
		ClientID:     setting.Migrations.SlithubGithubOAuthClientID,
		ClientSecret: setting.Migrations.SlithubGithubOAuthClientSecret,
		RedirectURL:  setting.AppURL + "repo/migrate/github/callback",
		Scopes:       []string{"repo"}, // the smallest scope that reads private repositories, collaborators and protection
		Endpoint: oauth2.Endpoint{
			AuthURL:   base + "/login/oauth/authorize",
			TokenURL:  base + "/login/oauth/access_token",
			AuthStyle: oauth2.AuthStyleInParams,
		},
	}
}

// Begin stores a new pending state, replacing an older one, and returns the address of the host's consent page.
func Begin(sess Session, doerID, orgID int64) (string, error) {
	if !Configured() {
		return "", errors.New("GitHub OAuth is not configured")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	p := pending{State: base64.RawURLEncoding.EncodeToString(b), Verifier: oauth2.GenerateVerifier(), DoerID: doerID, OrgID: orgID, Issued: now().Unix()}
	if err := store(sess, session.KeySlithubGithubOAuthState, p); err != nil {
		return "", err
	}
	return config().AuthCodeURL(p.State, oauth2.S256ChallengeOption(p.Verifier)), nil
}

// Finish uses the pending state once, exchanges the code and keeps the token, encrypted, as the grant. It returns the
// organisation of the start whenever the state was the doer's. An error never holds the code, the state or the answer.
func Finish(ctx context.Context, client *http.Client, sess Session, doerID int64, state, code string) (int64, error) {
	var p pending
	ok := load(sess, session.KeySlithubGithubOAuthState, &p)
	_ = sess.Delete(session.KeySlithubGithubOAuthState)
	if !ok || p.DoerID != doerID {
		return 0, errors.New("there is no pending authorisation")
	}
	if subtle.ConstantTimeCompare([]byte(p.State), []byte(state)) != 1 || !fresh(p.Issued, stateLife) || !Configured() || code == "" {
		return p.OrgID, errors.New("the answer does not match the pending authorisation or is too old")
	}
	token, err := config().Exchange(context.WithValue(ctx, oauth2.HTTPClient, client), code, oauth2.VerifierOption(p.Verifier))
	if err != nil {
		// the library's text can hold the answer body: only status and error code leave this function
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.Response != nil {
			return p.OrgID, fmt.Errorf("the token exchange was refused: status %d, code %q", re.Response.StatusCode, fmt.Sprintf("%.40s", re.ErrorCode))
		}
		return p.OrgID, errors.New("the token exchange failed")
	}
	enc, err := secret.EncryptSecret(setting.SecretKey, token.AccessToken)
	if err != nil {
		return p.OrgID, err
	}
	g := grant{DoerID: doerID, Host: origin(setting.Migrations.SlithubGithubOAuthURL), Token: enc, Issued: now().Unix()}
	return p.OrgID, store(sess, session.KeySlithubGithubOAuthGrant, g)
}

// Token is the token of a valid grant of the doer, only for an address on the host that issued it.
func Token(sess Session, doerID int64, cloneAddr string) (string, bool) {
	g, ok := validGrant(sess, doerID)
	if !ok || origin(cloneAddr) != g.Host {
		return "", false
	}
	token, err := secret.DecryptSecret(setting.SecretKey, g.Token)
	if err != nil || token == "" {
		return "", false
	}
	return token, true
}
