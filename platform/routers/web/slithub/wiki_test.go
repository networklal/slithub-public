// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/url"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/services/contexttest"
	wiki_service "gitea.dev/services/wiki"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWikiRestorePost(t *testing.T) {
	unittest.PrepareTestEnv(t)
	post := func(user int64, page, sha string) (int, string, string) {
		ctx, _ := contexttest.MockContext(t, "user2/repo1/wiki/"+page)
		ctx.SetPathParamRaw("*", page) // as chi gives it: not escaped again
		contexttest.LoadUser(t, ctx, user)
		contexttest.LoadRepo(t, ctx, 1)
		contexttest.MockRequestPostForm(ctx.Req, url.Values{"commit": {sha}})
		WikiRestorePost(ctx)
		return ctx.Resp.WrittenStatus(), ctx.Resp.Header().Get("Location"), ctx.Flash.ErrorMsg + ctx.Flash.SuccessMsg
	}
	ctx, _ := contexttest.MockContext(t, "user2/repo1")
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 1)
	repo, doer := ctx.Repo.Repository, ctx.Doer
	head := func() string {
		gitRepo, err := git.OpenRepository(t.Context(), repo.WikiStorageRepo())
		require.NoError(t, err)
		defer gitRepo.Close()
		id, err := gitRepo.GetRefCommitID(t.Context(), git.BranchPrefix+repo.DefaultWikiBranch)
		require.NoError(t, err)
		return id
	}
	require.NoError(t, wiki_service.AddWikiPage(t.Context(), doer, repo, "R", "one", "m"))
	first := head()
	require.NoError(t, wiki_service.EditWikiPage(t.Context(), doer, repo, "R", "R", "two", "m"))

	status, _, _ := post(5, "R", first)
	assert.Equal(t, http.StatusNotFound, status, "a reader")
	status, _, _ = post(2, "R", "HEAD")
	assert.Equal(t, http.StatusNotFound, status, "no commit ID")

	status, location, flash := post(2, "R", first)
	assert.Equal(t, http.StatusSeeOther, status)
	assert.Equal(t, "/user2/repo1/wiki/R", location)
	assert.Equal(t, "slithub.wiki.restored", flash)

	status, location, flash = post(2, "R", first)
	assert.Equal(t, http.StatusSeeOther, status)
	assert.Equal(t, "/user2/repo1/wiki/commit/"+first, location)
	assert.Contains(t, flash, "slithub.wiki.restore_unchanged")

	// a page name that a directory took answers on the commit page, not with a server error
	require.NoError(t, wiki_service.DeleteWikiPage(t.Context(), doer, repo, "R"))
	require.NoError(t, wiki_service.AddWikiPage(t.Context(), doer, repo, "R.md/x.md", "dir", "m"))
	status, location, flash = post(2, "R", first)
	assert.Equal(t, http.StatusSeeOther, status)
	assert.Equal(t, "/user2/repo1/wiki/commit/"+first, location)
	assert.Contains(t, flash, "repo.wiki.page_already_exists")
}
