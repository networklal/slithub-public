// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package context // slithub: BR-REPO-01-029

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/web/middleware"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestX25RedirectToRepoReadersOnly: contract X25 item 3: the target of an old name is shown only to a caller who may
// read it with the credential in use.
func TestX25RedirectToRepoReadersOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2}) // private, of user2
	user := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	deployKey := &deploykey_model.DeployKey{KeyID: 9001, RepoID: 2, Name: "x25", Fingerprint: "SHA256:x25", Mode: perm.AccessModeRead, KeyType: deploykey_model.KeyTypeSSH}
	require.NoError(t, db.Insert(t.Context(), deployKey))
	token := &auth_model.AccessToken{UID: 2, Name: "x25-restricted", Scope: auth_model.AccessTokenScopeAll}
	require.NoError(t, auth_model.NewAccessToken(t.Context(), token))
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: token.ID, OwnerID: 2, RepoIDs: []int64{1}}))

	for name, c := range map[string]struct {
		doer       *user_model.User
		key, value string
		scope      auth_model.AccessTokenScope
		readable   bool
	}{
		"reader":            {doer: user(2), readable: true},
		"administrator":     {doer: user(1), readable: true},
		"deploy key":        {doer: user_model.NewDeployKeyUserWithKeyID(deployKey.ID), readable: true},
		"stranger":          {doer: user(8)},
		"no doer":           {},
		"public-only token": {doer: user(2), scope: "public-only,read:repository"},
		"restricted token":  {doer: user(2), key: middleware.ContextDataKeyAuthCredential, value: "access-token:" + strconv.FormatInt(token.ID, 10)},
	} {
		req := httptest.NewRequest(http.MethodGet, "/user2/x25old/issues", nil).WithContext(reqctx.NewRequestContextForTest(t))
		resp := httptest.NewRecorder()
		base := NewBaseContext(resp, req)
		route := chi.NewRouteContext()
		route.URLParams.Add("username", "user2")
		route.URLParams.Add("reponame", "x25old")
		base.SetContextValue(chi.RouteCtxKey, route)
		if c.key != "" {
			base.Data[c.key] = c.value
		}
		if c.scope != "" {
			base.Data["ApiTokenScope"] = c.scope
		}
		readable, err := RedirectTargetReadable(base, c.doer, repo)
		require.NoError(t, err, name)
		assert.Equal(t, c.readable, readable, name)
		assert.Equal(t, c.readable, RedirectToRepo(base, c.doer, repo.ID), name)
		if c.readable {
			assert.Equal(t, http.StatusMovedPermanently, resp.Code, name)
			assert.Contains(t, resp.Header().Get("Location"), "/user2/repo2/issues", name)
		} else {
			assert.Empty(t, resp.Header().Get("Location"), name)
			assert.Empty(t, resp.Body.String(), name)
		}
	}
}
