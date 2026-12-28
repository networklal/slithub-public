// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-REPO-01-029

import (
	"net/http"
	"strconv"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestX25GitTokenRefusalNamesKnownOwner: contract X25 item 1 (R7): a rule text that names the owner goes only to a
// caller who may know it.
func TestX25GitTokenRefusalNamesKnownOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	load := func(id int64) *repo_model.Repository {
		return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
	}
	private := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 23}) // private organisation, member user5
	visible := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})  // public organisation

	refuse := func(owner *user_model.User, uid int64, credential string, repo *repo_model.Repository) (int, string) {
		ctx, resp := contexttest.MockContext(t, "POST /x/y.git/git-receive-pack")
		contexttest.LoadUser(t, ctx, uid)
		ctx.Data[middleware.ContextDataKeyAuthCredential] = credential
		require.True(t, RefuseGitToken(ctx, owner, repo, false))
		return resp.Code, resp.Body.String()
	}
	grant := func(uid int64) string {
		g := &auth_model.OAuth2Grant{UserID: uid, ApplicationID: 1, Counter: 1}
		_, err := db.GetEngine(t.Context()).Where("user_id = ? AND application_id = ?", uid, 1).Delete(new(auth_model.OAuth2Grant))
		require.NoError(t, err)
		require.NoError(t, db.Insert(t.Context(), g))
		return "oauth2-grant:" + strconv.FormatInt(g.ID, 10)
	}
	token := func(uid int64) string {
		tok := &auth_model.AccessToken{UID: uid, Name: "x25-rule", Scope: auth_model.AccessTokenScopeAll}
		require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
		return "access-token:" + strconv.FormatInt(tok.ID, 10)
	}
	kinds := map[string]struct {
		key              string
		value            any
		stranger, member string
		code             int
	}{
		"token kind blocked":       {registry.KeyTokenPolicyPersonal, registry.TokenPolicyBlocked, token(8), token(5), http.StatusUnauthorized},
		"application not approved": {registry.KeyOAuthAppsRestricted, true, grant(8), grant(5), http.StatusForbidden},
	}
	for name, k := range kinds {
		registry.Replace([]registry.Value{
			{ScopeKind: registry.ScopeOrg, ScopeID: 23, Key: k.key, Value: k.value},
			{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: k.key, Value: k.value},
		})
		// repository 40 has no private flag, but its owner is private
		for what, repo := range map[string]*repo_model.Repository{"repository 40": load(40), "missing": nil} {
			code, body := refuse(private, 8, k.stranger, repo)
			assert.Equal(t, http.StatusNotFound, code, "%s, stranger, %s", name, what)
			assert.Equal(t, "Repository not found", body, "%s, stranger, %s", name, what)
			code, body = refuse(private, 5, k.member, repo)
			assert.Equal(t, k.code, code, "%s, member, %s", name, what)
			assert.Contains(t, body, "privated_org", "%s, member, %s", name, what)
		}
		// below a visible organisation a private and a missing repository answer alike, with the rule text
		missingCode, missing := refuse(visible, 8, k.stranger, nil) // also the form of the snippet route
		assert.Equal(t, k.code, missingCode, name)
		assert.Contains(t, missing, "rule", name)
		code, body := refuse(visible, 8, k.stranger, load(3))
		assert.Equal(t, missingCode, code, name)
		assert.Equal(t, missing, body, name)
	}
}
