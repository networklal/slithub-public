// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wiki // slithub: BR-COLLAB-03-005

import (
	"io"
	"strings"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/wikipage"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func wikiHeadFile(t *testing.T, repo *repo_model.Repository, path string) (string, bool) {
	gitRepo, err := git.OpenRepository(t.Context(), repo.WikiStorageRepo())
	require.NoError(t, err)
	defer gitRepo.Close()
	commit, err := gitRepo.GetBranchCommit(t.Context(), repo.DefaultWikiBranch)
	require.NoError(t, err)
	entry, err := commit.GetTreeEntryByPath(t.Context(), gitRepo, path)
	if git.IsErrNotExist(err) {
		return "", false
	}
	require.NoError(t, err)
	r, err := entry.Blob(gitRepo).DataAsync(t.Context())
	require.NoError(t, err)
	defer r.Close()
	data, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(data), true
}

func TestSaveWikiPageExtras(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}) // its fixture wiki has no hooks, which need the built binary
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	ctx := t.Context()
	attachment := wikipage.AttachmentBlob{Path: "f.txt", Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("bytes")), nil }}
	require.NoError(t, SaveWikiPage(ctx, doer, repo, "", "X", "one", "m", true, wikipage.SaveExtras{Ext: ".adoc", Attachments: []wikipage.AttachmentBlob{attachment}}))
	got, _ := wikiHeadFile(t, repo, "uploads/X/f.txt")
	assert.Equal(t, "bytes", got)

	require.NoError(t, EditWikiPage(ctx, doer, repo, "X", "X", "two", "m"))
	got, ok := wikiHeadFile(t, repo, "X.adoc")
	assert.True(t, ok, "an edit keeps the format")
	assert.Equal(t, "two", got)

	err := AddWikiPage(ctx, doer, repo, "X", "c", "m")
	assert.True(t, repo_model.IsErrWikiAlreadyExist(err), "%v", err)
	require.NoError(t, AddWikiPage(ctx, doer, repo, "Y", "y", "m"))
	err = EditWikiPage(ctx, doer, repo, "Y", "X", "y", "m")
	assert.True(t, repo_model.IsErrWikiAlreadyExist(err), "a rename onto another page is refused: %v", err)

	// a rename records the redirect, and with new content it writes the move first
	require.NoError(t, EditWikiPage(ctx, doer, repo, "Y", "Z", "other content", "rename and edit"))
	got, _ = wikiHeadFile(t, repo, ".slithub/redirects.json")
	assert.JSONEq(t, `{"Y":"Z"}`, got)
	gitRepo, err := git.OpenRepository(ctx, repo.WikiStorageRepo())
	require.NoError(t, err)
	defer gitRepo.Close()
	commits, err := wikipage.PageCommits(ctx, gitRepo, repo.DefaultWikiBranch, "Z.md")
	require.NoError(t, err)
	assert.Len(t, commits, 3, "content, move and creation")

	require.NoError(t, EditWikiPage(ctx, doer, repo, "Z", "d/Z", "other content", "rename only"))
	commits, err = wikipage.PageCommits(ctx, gitRepo, repo.DefaultWikiBranch, "d/Z.md")
	require.NoError(t, err)
	assert.Len(t, commits, 4, "one commit for a pure rename")

	require.NoError(t, SaveWikiPage(ctx, doer, repo, "", "e/N", "n", "m", true, wikipage.SaveExtras{Ext: ".adoc"}))
	require.NoError(t, DeleteWikiPage(ctx, doer, repo, "e/N"))
	_, ok = wikiHeadFile(t, repo, "e/N.adoc")
	assert.False(t, ok)
}
