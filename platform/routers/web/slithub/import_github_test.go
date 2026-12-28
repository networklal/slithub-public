// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-MIG-01-007

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"
	"gitea.dev/services/migrations"
	slithub_importoauth "gitea.dev/services/slithub/importoauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImportGithubOAuthRoutes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	host := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"tok-value","token_type":"bearer"}`)
	}))
	defer host.Close()
	defer test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthURL, host.URL)()
	defer test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthClientID, "cid")()
	defer test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthClientSecret, "dummy")()
	defer test.MockVariableValue(&setting.Migrations.AllowedHostList, "loopback:*")()
	switches := func(egress, github bool) {
		registry.Replace([]registry.Value{
			{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestMigration.Key(), Value: egress},
			{ScopeKind: registry.ScopeInstance, Key: registry.KeyImportEnabled("github"), Value: github},
		})
	}
	defer registry.Replace(nil)
	switches(true, true)

	sess := session.NewMockMemStore("github-oauth")
	request := func(path string) (*httptest.ResponseRecorder, map[string][]string) {
		ctx, resp := contexttest.MockContext(t, path, contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, ctx, 2)
		ctx.Flash = &middleware.Flash{DataStore: ctx, Values: url.Values{}}
		u, err := url.Parse(path)
		require.NoError(t, err)
		if u.Path == "/repo/migrate/github/authorize" {
			ImportGithubAuthorize(ctx)
		} else {
			ImportGithubCallback(ctx)
		}
		return resp, ctx.Flash.Values
	}
	status := func(path string) int {
		resp, _ := request(path)
		return resp.Code
	}
	const authorize, callback = "/repo/migrate/github/authorize?org=3", "/repo/migrate/github/callback?code=c&state="
	begin := func() string {
		resp, _ := request(authorize)
		require.Equal(t, http.StatusSeeOther, resp.Code)
		u, err := url.Parse(resp.Header().Get("Location"))
		require.NoError(t, err)
		return u.Query().Get("state")
	}

	// every refusal state
	for name, refuse := range map[string]func() func(){
		"egress off":     func() func() { switches(false, true); return func() { switches(true, true) } },
		"importer off":   func() func() { switches(true, false); return func() { switches(true, true) } },
		"migrations off": func() func() { return test.MockVariableValue(&setting.Repository.DisableMigrations, true) },
		"not configured": func() func() { return test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthURL, "") },
	} {
		restore := refuse()
		assert.Equal(t, http.StatusNotFound, status(authorize), name)
		assert.Equal(t, http.StatusNotFound, status(callback+"x"), name)
		restore()
	}

	// the host answers with an error: flash, pending state removed
	state := begin()
	resp, flash := request("/repo/migrate/github/callback?error=access_denied&state=" + state)
	assert.Equal(t, "/repo/migrate?service_type=2&org=3", resp.Header().Get("Location"))
	assert.NotEmpty(t, flash["error"])
	assert.Nil(t, sess.Get(session.KeySlithubGithubOAuthState))
	_, flash = request(callback + state)
	assert.NotEmpty(t, flash["error"])
	assert.False(t, slithub_importoauth.Granted(sess, 2))

	resp, flash = request(callback + begin())
	assert.Equal(t, "/repo/migrate?service_type=2&org=3", resp.Header().Get("Location"))
	assert.NotEmpty(t, flash["success"])
	require.True(t, slithub_importoauth.Granted(sess, 2))

	// what MigratePost gets from the grant; the grant itself is only removed by MigratePost after a start
	token := func(change func(*forms.MigrateRepoForm, *migrations.MigrateOptions)) (bool, string, string) {
		ctx, _ := contexttest.MockContext(t, "/repo/migrate", contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, ctx, 2)
		form := &forms.MigrateRepoForm{Service: structs.GithubService}
		opts := &migrations.MigrateOptions{CloneAddr: host.URL + "/o/r.git"}
		change(form, opts)
		used, refusal := ImportGithubToken(ctx, form, opts)
		assert.Empty(t, form.AuthToken, "the token never reaches the form")
		return used, refusal, opts.AuthToken
	}
	used, refusal, got := token(func(*forms.MigrateRepoForm, *migrations.MigrateOptions) {})
	assert.Equal(t, []any{true, "", "tok-value"}, []any{used, refusal, got})
	used, _, got = token(func(_ *forms.MigrateRepoForm, o *migrations.MigrateOptions) { o.AuthToken = "typed" })
	assert.Equal(t, []any{false, "typed"}, []any{used, got})
	used, refusal, got = token(func(_ *forms.MigrateRepoForm, o *migrations.MigrateOptions) { o.Mirror = true })
	assert.False(t, used)
	assert.NotEmpty(t, refusal)
	assert.Empty(t, got)
	for _, change := range []func(*forms.MigrateRepoForm, *migrations.MigrateOptions){
		func(f *forms.MigrateRepoForm, _ *migrations.MigrateOptions) { f.Service = structs.GiteaService },
		func(_ *forms.MigrateRepoForm, o *migrations.MigrateOptions) { o.AuthUsername = "name" },
		func(_ *forms.MigrateRepoForm, o *migrations.MigrateOptions) {
			o.CloneAddr = "https://other.example/o/r.git"
		},
	} {
		used, _, got = token(change)
		assert.False(t, used)
		assert.Empty(t, got)
	}
	assert.True(t, slithub_importoauth.Granted(sess, 2))
}
