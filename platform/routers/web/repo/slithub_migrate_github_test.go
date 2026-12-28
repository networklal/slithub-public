// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-MIG-01-007

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	admin_model "gitea.dev/models/admin"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"
	slithub_importoauth "gitea.dev/services/slithub/importoauth"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-MIG-01-007, contract 6 (d): MigratePost with a grant refuses a pull mirror, and a typed token leaves the grant.
func TestMigratePostGithubGrant(t *testing.T) {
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
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestMigration.Key(), Value: true},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyImportEnabled("github"), Value: true},
	})
	defer registry.Replace(nil)

	sess := session.NewMockMemStore("github-migrate-post")
	to, err := slithub_importoauth.Begin(sess, 2, 0)
	require.NoError(t, err)
	u, err := url.Parse(to)
	require.NoError(t, err)
	_, err = slithub_importoauth.Finish(t.Context(), host.Client(), sess, 2, u.Query().Get("state"), "code")
	require.NoError(t, err)

	repos, tasks := unittest.GetCount(t, new(repo_model.Repository)), unittest.GetCount(t, new(admin_model.Task))
	post := func(name, token string) string {
		ctx, _ := contexttest.MockContext(t, "POST /repo/migrate", contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, ctx, 2)
		ctx.Flash = &middleware.Flash{DataStore: ctx, Values: url.Values{}}
		web.SetForm(ctx, &forms.MigrateRepoForm{
			Service: structs.GithubService, CloneAddr: host.URL + "/o/r.git", UID: 2, RepoName: name, Mirror: true, AuthToken: token,
		})
		MigratePost(ctx)
		assert.True(t, slithub_importoauth.Granted(sess, 2), "the grant stays")
		assert.Equal(t, repos, unittest.GetCount(t, new(repo_model.Repository)))
		assert.Equal(t, tasks, unittest.GetCount(t, new(admin_model.Task)))
		return ctx.Flash.ErrorMsg
	}
	assert.Equal(t, "slithub.migrate.github_oauth_mirror", post("a-mirror", ""))
	// with a typed token the authorisation is not used: the form goes on to the taken name
	assert.Contains(t, post("repo1", "typed"), "form.repo_name_been_taken")
}
