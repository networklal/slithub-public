// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package importoauth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func configure(t *testing.T, address string) {
	t.Cleanup(test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthURL, address))
	t.Cleanup(test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthClientID, "cid"))
	t.Cleanup(test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthClientSecret, "dummy"))
	t.Cleanup(test.MockVariableValue(&setting.SecretKey, "test-key"))
}

func at(t *testing.T, offset time.Duration) {
	when := time.Now().Add(offset)
	t.Cleanup(test.MockVariableValue(&now, func() time.Time { return when }))
}

func stateOf(t *testing.T, sess Session) string {
	to, err := Begin(sess, 2, 3)
	require.NoError(t, err)
	u, err := url.Parse(to)
	require.NoError(t, err)
	q := u.Query()
	assert.Equal(t, "repo", q.Get("scope"))
	assert.Equal(t, "S256", q.Get("code_challenge_method"))
	assert.Equal(t, "cid", q.Get("client_id"))
	assert.Equal(t, setting.AppURL+"repo/migrate/github/callback", q.Get("redirect_uri"))
	return q.Get("state")
}

func host(t *testing.T, body string) (*httptest.Server, *int) {
	calls := new(int)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s, calls
}

func TestStateOnce(t *testing.T) {
	server, calls := host(t, `{"access_token":"tok-value","token_type":"bearer"}`)
	configure(t, server.URL)
	finish := func(sess Session, doer int64, state string) (int64, error) {
		return Finish(t.Context(), server.Client(), sess, doer, state, "code")
	}

	sess := session.NewMockMemStore("s1")
	state := stateOf(t, sess)
	org, err := finish(sess, 2, state)
	require.NoError(t, err)
	assert.EqualValues(t, 3, org)
	_, err = finish(sess, 2, state) // used
	require.Error(t, err)
	assert.Equal(t, 1, *calls)

	state = stateOf(t, sess)
	_, err = finish(sess, 2, "forged")
	require.Error(t, err)
	_, err = finish(sess, 2, state) // a wrong answer used the state up
	require.Error(t, err)

	state = stateOf(t, sess)
	org, err = finish(sess, 4, state) // another user
	require.Error(t, err)
	assert.Zero(t, org)

	state = stateOf(t, sess)
	assert.EqualValues(t, 3, Abandon(sess, 2)) // the host answered with an error
	_, err = finish(sess, 2, state)
	require.Error(t, err)

	state = stateOf(t, sess)
	at(t, 11*time.Minute)
	_, err = finish(sess, 2, state)
	require.Error(t, err)
	assert.Equal(t, 1, *calls)

	refusing, _ := host(t, `{"error":"bad_verification_code","error_description":"tok-leak","access_token":"tok-leak"}`)
	configure(t, refusing.URL)
	sess = session.NewMockMemStore("s2")
	_, err = finish(sess, 2, stateOf(t, sess))
	require.ErrorContains(t, err, "bad_verification_code")
	assert.NotContains(t, err.Error(), "tok-leak")
	assert.False(t, Granted(sess, 2))
}

func granted(t *testing.T) Session {
	server, _ := host(t, `{"access_token":"tok-value","token_type":"bearer"}`)
	configure(t, "http://source.example:8090")
	sess := session.NewMockMemStore("g")
	state := stateOf(t, sess)
	t.Cleanup(test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthURL, server.URL))
	_, err := Finish(t.Context(), server.Client(), sess, 2, state, "code")
	require.NoError(t, err)
	return sess
}

func TestGrantAge(t *testing.T) {
	sess := granted(t)
	assert.NotContains(t, sess.Get(session.KeySlithubGithubOAuthGrant), "tok-value")
	at(t, 59*time.Minute)
	assert.True(t, Granted(sess, 2))
	at(t, 61*time.Minute)
	assert.False(t, Granted(sess, 2))
	assert.Nil(t, sess.Get(session.KeySlithubGithubOAuthGrant), "an expired grant is removed")

	assert.False(t, Granted(granted(t), 4), "another doer") // its own session: the lookup removes the grant
}

func TestTokenHost(t *testing.T) {
	sess := granted(t)
	issuer := setting.Migrations.SlithubGithubOAuthURL // http://127.0.0.1:port
	u, err := url.Parse(issuer)
	require.NoError(t, err)

	token, ok := Token(sess, 2, issuer+"/o/r.git")
	assert.True(t, ok)
	assert.Equal(t, "tok-value", token)
	for _, addr := range []string{
		"http://127.0.0.1:1/o/r.git", "https://" + u.Host + "/o/r.git", "http://127.0.0.1.example:" + u.Port() + "/o/r.git",
		"http://user@" + u.Host + "/o/r.git", "file:///o/r.git", "",
	} {
		_, ok := Token(sess, 2, addr)
		assert.False(t, ok, addr)
	}
	assert.Equal(t, origin("https://GitHub.com/o/r"), origin("https://github.com:443"))

	// a removed configuration ends the grant
	defer test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthURL, "")()
	_, ok = Token(sess, 2, issuer+"/o/r.git")
	assert.False(t, ok)
	assert.False(t, Granted(sess, 2))
}

func TestTokenDoer(t *testing.T) {
	sess := granted(t)
	_, ok := Token(sess, 4, setting.Migrations.SlithubGithubOAuthURL+"/o/r.git")
	assert.False(t, ok)
}

func TestConfigured(t *testing.T) {
	defer test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthURL, "")()
	assert.False(t, Configured())
	_, err := Begin(session.NewMockMemStore("c"), 2, 0)
	require.Error(t, err)

	setting.Migrations.SlithubGithubOAuthURL = "http://source.example:8090"
	assert.True(t, Configured())
	assert.Equal(t, "source.example:8090", Host())
}
