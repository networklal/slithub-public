// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"os"
	"strings"
	"testing"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var scanToken = "ghp_" + strings.Repeat("a1", 18)

func TestSecretIn(t *testing.T) {
	for want, in := range map[string]string{
		"private_key":           "-----BEGIN RSA PRIVATE KEY-----", // secret-scan:fixture
		"aws_access_key_id":     "AKIA" + strings.Repeat("Q", 16),
		"github_token":          scanToken,
		"gitlab_token":          "glpat-" + strings.Repeat("b", 20),
		"personal access token": "slpat_" + strings.Repeat("c", 40),
		"":                      "nothing to see",
	} {
		assert.Equal(t, want, SecretIn([]byte("key = "+in)), want)
	}
}

func TestScanCommits(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, git.InitRepositoryLocal(t.Context(), dir, true, "sha1"))
	repo := pathRepo(dir)
	run := func(stdin string, cmd *gitcmd.Command) string {
		env := append(os.Environ(), "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.com", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.com")
		out, _, err := cmd.WithRepo(repo).WithEnv(env).WithStdinBytes([]byte(stdin)).RunStdString(t.Context())
		require.NoError(t, err)
		return strings.TrimSpace(out)
	}
	blob := func(content string) string { return run(content, gitcmd.NewCommand("hash-object", "-w", "--stdin")) }
	commit := func(entries string, parent ...string) string {
		cmd := gitcmd.NewCommand("commit-tree", "-m", "c").AddDynamicArguments(run(entries, gitcmd.NewCommand("mktree")))
		for _, p := range parent {
			cmd.AddOptionValues("-p", p)
		}
		return run("", cmd)
	}
	leak := "100644 blob " + blob("key = "+scanToken) + "\ta.txt\n"
	first := commit(leak)
	removed := commit("", first)
	second := commit("100644 blob "+blob("k="+scanToken)+"\tb.txt\n", removed)

	found, err := ScanCommits(t.Context(), repo, []string{first, removed, second}, 10)
	require.NoError(t, err)
	a, b := Finding{Commit: first, Path: "a.txt", Pattern: "github_token"}, Finding{Commit: second, Path: "b.txt", Pattern: "github_token"}
	assert.Equal(t, []Finding{a, b}, found, "a commit that only removes a file is no finding")
	found, err = ScanCommits(t.Context(), repo, []string{second, first}, 10)
	require.NoError(t, err)
	assert.Equal(t, []Finding{b, a}, found, "in the order given")
	found, err = ScanCommits(t.Context(), repo, []string{first, second}, 1)
	require.NoError(t, err)
	assert.Equal(t, []Finding{a}, found)

	// the merge commit itself adds the file (X21c finding 31)
	merge := commit("100644 blob "+blob("m="+scanToken)+"\tm.txt\n", removed, commit(""))
	found, err = ScanCommits(t.Context(), repo, []string{merge}, 10)
	require.NoError(t, err)
	assert.Equal(t, []Finding{{Commit: merge, Path: "m.txt", Pattern: "github_token"}}, found)

	setInstance(t, registry.KeyPushSecretScanMaxBytes, int64(8))
	found, err = ScanCommits(t.Context(), repo, []string{first}, 10)
	require.NoError(t, err)
	assert.Empty(t, found)
}
