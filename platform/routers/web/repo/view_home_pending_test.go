// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

// A pending-deletion repository (BR-REPO-01-027, A-379 item 2) never answers a feed: the Home dispatch
// renders the 404 notice page before handleRepoHomeFeed, for .rss and for Accept: application/rss+xml.
func TestHomePendingDeletionNoFeed(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer func(v bool) { setting.Other.EnableFeed = v }(setting.Other.EnableFeed)
	setting.Other.EnableFeed = true

	for _, c := range []struct{ path, accept, reponame string }{
		{"/user2/repo1.rss", "", "repo1.rss"},
		{"/user2/repo1.atom", "", "repo1.atom"},
		{"/user2/repo1", "application/rss+xml", "repo1"},
		{"/user2/repo1", "application/atom+xml", "repo1"},
	} {
		ctx, resp := contexttest.MockContext(t, c.path)
		ctx.Req.Header.Set("Accept", c.accept)
		ctx.SetPathParam("username", "user2")
		ctx.SetPathParam("reponame", c.reponame)
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		contexttest.LoadRepo(t, ctx, 1)
		ctx.Data["SlithubPendingDeletion"] = true
		Home(ctx)
		assert.Equal(t, http.StatusNotFound, resp.Code, c.path+" "+c.accept)
		assert.Equal(t, true, ctx.Data["SlithubPendingOwner"], c.path+" "+c.accept) // user2 owns repo1: the page was the owner's (L2)
		assert.Empty(t, resp.Header().Get("Content-Type"), c.path+" "+c.accept)
		assert.Empty(t, resp.Body.String(), c.path+" "+c.accept)
	}
}

// A web token without the repository read scope is still refused on the pending page.
func TestHomePendingDeletionTokenScope(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx, resp := contexttest.MockContext(t, "/user2/repo1")
	ctx.SetPathParam("username", "user2")
	ctx.SetPathParam("reponame", "repo1")
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	contexttest.LoadRepo(t, ctx, 1)
	ctx.Data["SlithubPendingDeletion"] = true
	ctx.Data["ApiTokenScope"] = auth_model.AccessTokenScopeReadUser
	Home(ctx)
	assert.Equal(t, http.StatusForbidden, resp.Code)
}
