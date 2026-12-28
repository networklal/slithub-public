// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule // slithub: BR-REPO-06-001

import (
	"os/exec"
	"strings"
	"testing"

	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mergeRepo is a bare repository without refs whose head merges two clean commits and adds, in the merge commit
// itself, the file name with content.
func mergeRepo(t *testing.T, name, content string) (*git.Repository, string) {
	t.Helper()
	dir := t.TempDir()
	run := func(stdin string, args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Stdin = strings.NewReader(stdin)
		c.Env = append(c.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := c.CombinedOutput()
		require.NoError(t, err, "git %s failed", args[0])
		return strings.TrimSpace(string(out))
	}
	run("", "init", "--bare", "-q", ".")
	blob := func(s string) string { return run(s, "hash-object", "-w", "--stdin") }
	tree := func(entries ...string) string {
		var b strings.Builder
		for i := 0; i < len(entries); i += 2 {
			b.WriteString("100644 blob " + blob(entries[i+1]) + "\t" + entries[i] + "\n")
		}
		return run(b.String(), "mktree")
	}
	base := run("", "commit-tree", tree("a.txt", "a"), "-m", "base")
	side := run("", "commit-tree", tree("a.txt", "a", "s.txt", "s"), "-p", base, "-m", "side")
	main := run("", "commit-tree", tree("a.txt", "a", "m.txt", "m"), "-p", base, "-m", "main")
	head := run("", "commit-tree", tree("a.txt", "a", "m.txt", "m", "s.txt", "s", name, content), "-p", main, "-p", side, "-m", "merge")
	gitRepo, err := git.OpenRepository(t.Context(), pathRepo(dir))
	require.NoError(t, err)
	t.Cleanup(func() { gitRepo.Close() })
	return gitRepo, head
}

// TestSlithubMergeCommit (A-423 findings 31 and 37): a file the merge commit itself brings is refused, scanned and
// recorded on a bypass; files it only takes over from a parent are not listed again.
func TestSlithubMergeCommit(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner, repo := loadUser(t, 2), loadRepo(t, 1)
	zero, ref := strings.Repeat("0", 40), git.RefNameFromBranch("main")
	gitRepo, head := mergeRepo(t, "blocked.dat", "t=ghp_"+strings.Repeat("a", 36))

	found, err := Findings(ctx, gitRepo, nil, head, 10)
	require.NoError(t, err)
	require.Len(t, found, 1)
	assert.Equal(t, Finding{Commit: head, Path: "blocked.dat", Pattern: "github_token"}, found[0])

	setRepo(t, owner, repo, registry.KeyPushForbiddenFileNames, `blocked\.dat$`)
	msg, err := checkRef(ctx, owner, repo, gitRepo, nil, false, zero, head, ref, bypassReq{})
	require.NoError(t, err)
	assert.Contains(t, msg, "push.forbidden_file_names")

	setRepo(t, owner, repo, registry.KeyPushForbiddenFileNames, "")
	setRepo(t, owner, repo, registry.KeyPushRejectSecrets, true)
	msg, err = checkRef(ctx, owner, repo, gitRepo, nil, false, zero, head, ref, bypassReq{given: true, reason: "needed"})
	require.NoError(t, err)
	assert.Empty(t, msg)
	assert.EqualValues(t, 1, countEvents(t, ActionSecretBypass))
}

func TestSlithubChangedFilesCombined(t *testing.T) { // slithub: BR-REPO-06-001
	out := "::000000 000000 100644 0 0 aaaa AA\x00new\x00::100644 100644 100644 1 2 bbbb MM\x00resolved\x00" +
		"::000000 100644 100644 0 1 cccc AM\x00one-side\x00::100644 100644 000000 1 2 0 DD\x00gone\x00"
	paths, blobs, status := changedFiles(out)
	assert.Equal(t, []string{"new", "resolved", "one-side"}, paths)
	assert.Equal(t, []string{"aaaa", "bbbb", "cccc"}, blobs)
	assert.Equal(t, []string{"A", "M", "M"}, status)
}
