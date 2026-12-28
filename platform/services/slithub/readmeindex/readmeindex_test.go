// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package readmeindex

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	_ "gitea.dev/models"
	_ "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	slithub_repoindex_model "gitea.dev/models/slithub/repoindex"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestClean(t *testing.T) {
	assert.Equal(t, "ab", clean([]byte("a\x00b"), false))
	assert.Empty(t, clean([]byte{'a', 0xff, 'b'}, false))
	cut := clean([]byte(strings.Repeat("a", 3)+"\xc3"), true)
	assert.Equal(t, "aaa", cut)
	assert.True(t, utf8.ValidString(cut))
}

// TestBackfillMovesOn (A-414 20): each run takes the next repository; a row without a repository is removed.
func TestBackfillMovesOn(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	defer test.MockVariableValue(&readmeBackfillBatch, 1)()
	require.NoError(t, slithub_repoindex_model.Upsert(ctx, 999999, "x", "y"))
	rows := func() int64 {
		n, err := unittest.GetXORMEngine().Count(new(slithub_repoindex_model.RepoReadme))
		require.NoError(t, err)
		return n
	}
	require.NoError(t, RunBackfill(ctx))
	_, has, err := slithub_repoindex_model.Get(ctx, 999999)
	require.NoError(t, err)
	assert.False(t, has)
	assert.EqualValues(t, 1, rows())
	require.NoError(t, RunBackfill(ctx))
	assert.EqualValues(t, 2, rows())
}

// TestReadmeCap: the root README of the default branch is stored, cut at the bound.
func TestReadmeCap(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	defer test.MockVariableValue(&maxReadmeBytes, 7)()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	gitRepo, err := git.OpenRepository(ctx, repo.CodeStorageRepo())
	require.NoError(t, err)
	defer gitRepo.Close()
	commit, err := gitRepo.GetBranchCommit(ctx, repo.DefaultBranch)
	require.NoError(t, err)
	require.NoError(t, Update(ctx, repo, gitRepo, commit))
	row, has, err := slithub_repoindex_model.Get(ctx, repo.ID)
	require.NoError(t, err)
	require.True(t, has)
	assert.Len(t, row.Content, 7)
	assert.Equal(t, commit.ID.String(), row.CommitID)
}

// TestPickReadme (SA-17): the first root README by name; a folder's README does not count.
func TestPickReadme(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	for i, c := range []struct {
		files []string
		want  string
	}{
		{[]string{"README.md", "a.txt"}, "README.md"},
		{[]string{"readme"}, "readme"},
		{[]string{"README.rst"}, "README.rst"},
		{[]string{"a.txt", "readmes.md"}, ""},
		{[]string{"docs/README.md"}, ""},
		{[]string{"readme.txt", "README.md"}, "README.md"},
	} {
		branch := "pick" + strconv.Itoa(i)
		stream := "commit refs/heads/" + branch + "\ncommitter A <a@example.com> 1 +0000\ndata 1\nm\n"
		for _, path := range c.files {
			stream += "M 100644 inline " + path + "\ndata 1\nx\n"
		}
		require.NoError(t, gitcmd.NewCommand("fast-import", "--quiet").WithRepo(repo.CodeStorageRepo()).WithStdinBytes([]byte(stream+"\n")).Run(ctx))
		gitRepo, err := git.OpenRepository(ctx, repo.CodeStorageRepo())
		require.NoError(t, err)
		commit, err := gitRepo.GetBranchCommit(ctx, branch)
		require.NoError(t, err)
		entry, err := pick(ctx, gitRepo, commit)
		require.NoError(t, err)
		got := ""
		if entry != nil {
			got = entry.Name()
		}
		assert.Equal(t, c.want, got, c.files)
		gitRepo.Close()
	}
}
