// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMergeCommits: X18a 4.7. The commits a change request merge brings include the head commits that
// refs/pull/<n>/head already holds.
func TestMergeCommits(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	write := func(name string) {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644))
		run("add", "-A")
		run("commit", "-q", "-m", name)
	}
	run("init", "-q", "-b", "main")
	write("base.txt")
	m0 := run("rev-parse", "HEAD")
	run("checkout", "-q", "-b", "feat")
	write("x.txt")
	x := run("rev-parse", "HEAD")
	run("update-ref", "refs/pull/1/head", x)
	run("checkout", "-q", "main")
	run("merge", "-q", "--no-ff", "-m", "merge", "feat")
	n := run("rev-parse", "HEAD")
	run("reset", "-q", "--hard", m0)
	run("branch", "-q", "-D", "feat")
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), dir)
	require.NoError(t, err)
	defer gitRepo.Close()

	// i: the merge commit and the head commit are new to the branch; the CheckRef listing sees only the merge commit
	got, err := mergeCommits(t.Context(), gitRepo, nil, m0, n)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{n, x}, got)
	assert.Equal(t, []string{n}, strings.Fields(run("rev-list", n, "--not", "--all")), "--all hides the head commit")

	// ii: a push that is not a change request merge runs no git (a nil context would panic)
	assert.False(t, RefuseMerge(nil, nil, m0, n, git.RefNameFromBranch("main"), false))

	// iii: fast-forward, the head commits themselves
	got, err = mergeCommits(t.Context(), gitRepo, nil, m0, x)
	require.NoError(t, err)
	assert.Equal(t, []string{x}, got)
}
