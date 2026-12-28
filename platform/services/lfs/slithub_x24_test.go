// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package lfs // slithub: BR-ADMIN-08-010

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestX24LFSMissingRepoAnswersAsPrivate: contract X24 item 1: a caller who may not read a repository gets the same
// status, body and challenge for it and for a repository that does not exist, on the batch path and the lock handlers.
func TestX24LFSMissingRepoAnswersAsPrivate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	lfsToken, err := GetLFSAuthTokenWithBearer(AuthTokenOptions{Op: "download", UserID: 2, RepoID: repo1.ID})
	require.NoError(t, err)

	type caller struct {
		uid    int64
		scope  auth_model.AccessTokenScope
		bearer string
		cred   string // request credential of an access token
	}
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: 3, OwnerID: 2, RepoIDs: []int64{1}}))
	do := func(c caller, repo string, handler func(ctx *context.Context)) [3]any {
		ctx, resp := contexttest.MockContext(t, "POST /user2/"+repo+".git/info/lfs/locks")
		if c.uid != 0 {
			ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: c.uid})
			ctx.IsSigned = true
		}
		if c.scope != "" {
			ctx.Data["IsApiToken"] = true
			ctx.Data["ApiTokenScope"] = c.scope
		}
		if c.cred != "" {
			ctx.Data["IsApiToken"] = true
			ctx.Data[middleware.ContextDataKeyAuthCredential] = c.cred
		}
		ctx.Req.Header.Set("Authorization", c.bearer)
		ctx.SetPathParam("username", "user2")
		ctx.SetPathParam("reponame", repo)
		ctx.SetPathParam("lid", "1")
		handler(ctx)
		return [3]any{resp.Code, resp.Body.String(), resp.Header().Get("WWW-Authenticate")}
	}
	batch := func(ctx *context.Context) {
		getAuthenticatedRepository(ctx, &requestContext{User: "user2", Repo: ctx.PathParam("reponame"), Authorization: ctx.Req.Header.Get("Authorization")}, false)
	}
	locks := map[string]func(ctx *context.Context){"list": GetListLockHandler, "create": PostLockHandler, "verify": VerifyLockHandler, "unlock": UnLockHandler}

	refused := []caller{
		{}, {uid: 5}, {bearer: lfsToken}, // anonymous, stranger, an LFS token of another repository
		{uid: 5, scope: "public-only,write:repository"}, {uid: 5, scope: "read:user"},
		{uid: 2, cred: "access-token:3"}, // the owner's token restricted to repository 1
	}
	for name, handler := range map[string]func(ctx *context.Context){"batch": batch, "list": GetListLockHandler, "create": PostLockHandler, "verify": VerifyLockHandler, "unlock": UnLockHandler} {
		for _, c := range refused {
			private := do(c, "repo2", handler)
			assert.Equal(t, http.StatusUnauthorized, private[0], "%s %+v", name, c)
			assert.NotEmpty(t, private[2], "%s %+v", name, c)
			assert.Equal(t, private, do(c, "x24-missing", handler), "%s %+v", name, c)
		}
	}

	// allowed: the owner reads the private repository, a stranger the public one
	owner := caller{uid: 2}
	assert.Equal(t, http.StatusOK, do(owner, "repo2", batch)[0])
	assert.Equal(t, http.StatusOK, do(owner, "repo2", GetListLockHandler)[0])
	assert.Equal(t, http.StatusOK, do(owner, "repo2", VerifyLockHandler)[0])
	assert.Equal(t, http.StatusOK, do(caller{uid: 5}, "repo1", batch)[0])
	assert.Equal(t, http.StatusOK, do(caller{uid: 5}, "repo1", GetListLockHandler)[0])
	// the other cells: a missing repository for the owner, the public one for nobody and the owner
	for _, h := range []func(ctx *context.Context){batch, GetListLockHandler} {
		assert.Equal(t, http.StatusUnauthorized, do(owner, "x24-missing", h)[0])
		assert.Equal(t, http.StatusOK, do(owner, "repo1", h)[0])
	}
	assert.Equal(t, http.StatusOK, do(caller{}, "repo1", batch)[0])
	assert.Equal(t, http.StatusUnauthorized, do(caller{}, "repo1", GetListLockHandler)[0]) // locks need sign-in

	// the owner's token keeps its scope refusal on a repository the owner may read
	for name, handler := range locks {
		assert.Equal(t, http.StatusForbidden, do(caller{uid: 2, scope: "read:user"}, "repo2", handler)[0], name)
		assert.Equal(t, http.StatusForbidden, do(caller{uid: 2, scope: "public-only,write:repository"}, "repo2", handler)[0], name)
	}
}
