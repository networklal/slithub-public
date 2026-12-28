// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package wiki

import (
	"testing"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/wikipage"
	"gitea.dev/modules/test"
	wiki_service "gitea.dev/services/wiki"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRestore(t *testing.T) {
	repo, owner, reader := setup(t)
	ctx := t.Context()
	require.NoError(t, wiki_service.SaveWikiPage(ctx, owner, repo, "", "R", "one", "m", true, wikipage.SaveExtras{Ext: ".adoc"}))
	first := head(t, repo)
	require.NoError(t, wiki_service.SaveWikiPage(ctx, owner, repo, "R", "R", "two", "m", false, wikipage.SaveExtras{Ext: ".md"}))
	before := head(t, repo)

	_, _, err := Restore(ctx, reader, repo, "R", first)
	assert.ErrorIs(t, err, ErrNotFound)
	for _, sha := range []string{"", "HEAD", "0123456789012345678901234567890123456789", "--all"} {
		_, _, err = Restore(ctx, owner, repo, "R", sha)
		assert.ErrorIs(t, err, ErrNotFound, sha)
	}
	assert.Equal(t, before, head(t, repo))

	target, message, err := Restore(ctx, owner, repo, "R", first)
	require.NoError(t, err)
	assert.EqualValues(t, "R", target)
	assert.Equal(t, "Restore R to "+first[:7], message)
	path, err := headPage(ctx, repo, "R")
	require.NoError(t, err)
	assert.Equal(t, "R.adoc", path, "the format comes back")
	require.NoError(t, gitcmd.NewCommand("merge-base", "--is-ancestor").AddDynamicArguments(before, head(t, repo)).WithRepo(repo.WikiStorageRepo()).Run(ctx))
	_, _, err = Restore(ctx, owner, repo, "R", first)
	assert.ErrorIs(t, err, ErrRestoreNoChange)

	require.NoError(t, wiki_service.EditWikiPage(ctx, owner, repo, "R", "Moved", "three", "m"))
	target, _, err = Restore(ctx, owner, repo, "R", first)
	require.NoError(t, err)
	assert.EqualValues(t, "Moved", target, "through the redirect")

	require.NoError(t, wiki_service.DeleteWikiPage(ctx, owner, repo, "Moved"))
	target, _, err = Restore(ctx, owner, repo, "R", first)
	require.NoError(t, err)
	assert.EqualValues(t, "R", target, "recreated when neither exists")
}

func TestRestoreTargets(t *testing.T) {
	repo, owner, reader := setup(t)
	ctx := t.Context()
	require.NoError(t, wiki_service.SaveWikiPage(ctx, owner, repo, "", "T", "a long enough text to be paired as a rename", "m", true,
		wikipage.SaveExtras{Attachments: []wikipage.AttachmentBlob{{Path: "a.md", Open: attach("a.md", "a").Open}}}))
	created := head(t, repo)
	require.NoError(t, wiki_service.EditWikiPage(ctx, owner, repo, "T", "U", "a long enough text to be paired as a rename", "m"))
	renamed := head(t, repo)
	require.NoError(t, wiki_service.DeleteWikiPage(ctx, owner, repo, "U"))
	deleted := head(t, repo)

	gitRepo, err := git.OpenRepository(ctx, repo.WikiStorageRepo())
	require.NoError(t, err)
	defer gitRepo.Close()
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, owner)
	require.NoError(t, err)
	readerPerm, err := access_model.GetDoerRepoPermission(ctx, repo, reader)
	require.NoError(t, err)

	assert.Equal(t, []RestoreTarget{{Title: "T", WebPath: "T"}}, RestoreTargets(ctx, owner, repo, perm, gitRepo, created, true))
	assert.Equal(t, []RestoreTarget{{Title: "U", WebPath: "U"}}, RestoreTargets(ctx, owner, repo, perm, gitRepo, renamed, true))
	assert.Empty(t, RestoreTargets(ctx, owner, repo, perm, gitRepo, deleted, true))
	// a pushed name whose address would leave the wiki gets no restore form
	require.NoError(t, wiki_service.AddWikiPage(ctx, owner, repo, "%252e%252e/%252e%252e/x.md", "x", "m"))
	dots, err := git.OpenRepository(ctx, repo.WikiStorageRepo())
	require.NoError(t, err)
	defer dots.Close()
	pushed, err := dots.GetBranchCommit(ctx, repo.DefaultWikiBranch)
	require.NoError(t, err)
	_, err = pushed.GetTreeEntryByPath(ctx, dots, "%2e%2e/%2e%2e/x.md")
	require.NoError(t, err)
	assert.Empty(t, RestoreTargets(ctx, owner, repo, perm, dots, pushed.ID.String(), true))
	assert.Empty(t, RestoreTargets(ctx, owner, repo, perm, gitRepo, created, false), "a code commit")
	assert.Empty(t, RestoreTargets(ctx, reader, repo, readerPerm, gitRepo, created, true))
	for _, set := range []*bool{&repo.IsArchived, &repo.IsMirror} {
		*set = true
		assert.Empty(t, RestoreTargets(ctx, owner, repo, perm, gitRepo, created, true))
		*set = false
	}
}

func TestRestoreWithoutWiki(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2}) // no wiki
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, _, err := Restore(t.Context(), owner, repo, "Home", "1234567")
	assert.ErrorIs(t, err, ErrNotFound)
}

func TestRestoreTargetsBound(t *testing.T) {
	repo, owner, _ := setup(t)
	ctx := t.Context()
	require.NoError(t, wiki_service.AddWikiPage(ctx, owner, repo, "Bound", "x", "m"))
	gitRepo, err := git.OpenRepository(ctx, repo.WikiStorageRepo())
	require.NoError(t, err)
	defer gitRepo.Close()
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, owner)
	require.NoError(t, err)
	assert.Len(t, RestoreTargets(ctx, owner, repo, perm, gitRepo, head(t, repo), true), 1)
	defer test.MockVariableValue(&setting.Git.MaxGitDiffFiles, 0)()
	assert.Empty(t, RestoreTargets(ctx, owner, repo, perm, gitRepo, head(t, repo), true))
	setting.Git.MaxGitDiffFiles = -1 // no limit
	assert.Len(t, RestoreTargets(ctx, owner, repo, perm, gitRepo, head(t, repo), true), 1)
}
