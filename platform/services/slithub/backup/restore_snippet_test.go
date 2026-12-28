// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRestoreSnippetHead(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.RepoRootPath, t.TempDir())()
	dir := t.TempDir()
	bundle := filepath.Join(dir, "repos", "-snippets", "7.git.bundle")
	require.NoError(t, os.MkdirAll(filepath.Dir(bundle), 0o755))
	src := t.TempDir()
	git := func(cmd *gitcmd.Command) string {
		out, _, err := cmd.WithDir(src).WithEnv(append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com",
			"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")).RunStdString(t.Context())
		require.NoError(t, err)
		return strings.TrimSpace(out)
	}
	git(gitcmd.NewCommand("init", "--bare", "--quiet"))
	tree := git(gitcmd.NewCommand("mktree"))
	commit := git(gitcmd.NewCommand("commit-tree", "-m", "c").AddDynamicArguments(tree))
	git(gitcmd.NewCommand("update-ref", "refs/heads/main").AddDynamicArguments(commit))
	git(gitcmd.NewCommand("bundle", "create").AddDynamicArguments(bundle).AddArguments("--all"))
	for _, marker := range []string{"nobody/plain.git.empty"} {
		p := filepath.Join(dir, "repos", filepath.FromSlash(marker))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, nil, 0o600))
	}
	require.NoError(t, restoreRepos(t.Context(), dir))

	config := func(repo, key string) string {
		out, _, _ := gitcmd.NewCommand("config", "--get").AddDynamicArguments(key).
			WithDir(filepath.Join(setting.RepoRootPath, filepath.FromSlash(repo))).RunStdString(t.Context())
		return strings.TrimSpace(out)
	}
	head, err := os.ReadFile(filepath.Join(setting.RepoRootPath, "-snippets", "7.git", "HEAD"))
	require.NoError(t, err)
	assert.Equal(t, "ref: refs/heads/main", strings.TrimSpace(string(head)))
	restored, _, err := gitcmd.NewCommand("rev-parse", "refs/heads/main").
		WithDir(filepath.Join(setting.RepoRootPath, "-snippets", "7.git")).RunStdString(t.Context())
	require.NoError(t, err)
	assert.Equal(t, commit, strings.TrimSpace(restored), "the bundle's history is fetched")
	for _, key := range []string{"receive.denyDeletes", "receive.denyNonFastForwards"} {
		assert.Equal(t, "true", config("-snippets/7.git", key), key)
		assert.Empty(t, config("nobody/plain.git", key), key)
	}
}
