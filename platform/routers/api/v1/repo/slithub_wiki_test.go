// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-COLLAB-03-006

import (
	"encoding/base64"
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/wikipage"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	wiki_service "gitea.dev/services/wiki"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEditWikiPageFormats(t *testing.T) {
	unittest.PrepareTestEnv(t)
	patch := func(title string) int {
		ctx, _ := contexttest.MockAPIContext(t, "user2/repo1/wiki/page/Foo")
		ctx.SetPathParam("pageName", "Foo")
		contexttest.LoadUser(t, ctx, 2)
		contexttest.LoadRepo(t, ctx, 1)
		web.SetForm(ctx, &api.CreateWikiPageOptions{Title: title, ContentBase64: base64.StdEncoding.EncodeToString([]byte("new " + title))})
		EditWikiPage(ctx)
		return ctx.Resp.WrittenStatus()
	}
	ctx, _ := contexttest.MockContext(t, "user2/repo1")
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 1)
	repo := ctx.Repo.Repository
	require.NoError(t, wiki_service.SaveWikiPage(t.Context(), ctx.Doer, repo, "", "Foo", "old", "m", true, wikipage.SaveExtras{Ext: ".adoc"}))

	files := func() []string {
		gitRepo, err := git.OpenRepository(t.Context(), repo.WikiStorageRepo())
		require.NoError(t, err)
		defer gitRepo.Close()
		commit, err := gitRepo.GetBranchCommit(t.Context(), repo.DefaultWikiBranch)
		require.NoError(t, err)
		pages, err := wikipage.ListPages(t.Context(), gitRepo, commit)
		require.NoError(t, err)
		var names []string
		for _, p := range pages {
			names = append(names, p.GitPath)
		}
		return names
	}
	assert.Equal(t, http.StatusOK, patch("Foo"))
	assert.Contains(t, files(), "Foo.adoc")
	assert.NotContains(t, files(), "Foo.md")
	before := files()
	assert.Equal(t, http.StatusBadRequest, patch("Home"))
	assert.Equal(t, http.StatusBadRequest, patch("_edit"))
	assert.Equal(t, before, files())
}
