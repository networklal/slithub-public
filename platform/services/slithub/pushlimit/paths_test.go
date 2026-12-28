// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushlimit

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/git/gitrepo"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestObjectPaths: the paths of the wanted blobs of the pushed commits, without control characters; the walk stops
// when every one is found.
func TestObjectPaths(t *testing.T) {
	dir := t.TempDir()
	run := func(cmd *gitcmd.Command) string {
		out, _, err := cmd.WithDir(dir).RunStdString(t.Context())
		require.NoError(t, err)
		return strings.TrimSpace(out)
	}
	commit := func() *gitcmd.Command {
		return gitcmd.NewCommand("-c", "user.name=t", "-c", "user.email=t@example.com", "commit-tree")
	}
	run(gitcmd.NewCommand("init", "-q", "--bare"))
	blob := func(content string) string {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "in"), []byte(content), 0o600))
		return run(gitcmd.NewCommand("hash-object", "-w", "in"))
	}
	tree := func(entries string) string {
		out, _, err := gitcmd.NewCommand("mktree").WithDir(dir).WithStdinBytes([]byte(entries)).RunStdString(t.Context())
		require.NoError(t, err)
		return strings.TrimSpace(out)
	}
	one, two := blob("one"), blob("two")
	sub := tree("100644 blob " + one + "\ta b.dat\n")
	first := run(commit().AddDynamicArguments(tree("040000 tree "+sub+"\tdir\n")).AddArguments("-m", "1"))
	second := run(commit().AddDynamicArguments(tree("040000 tree "+sub+"\tdir\n100644 blob "+two+"\ttwo.dat\n")).AddArguments("-m", "2").AddOptionValues("-p", first))

	paths := objectPaths(t.Context(), gitrepo.RepositoryUnmanaged(dir), os.Environ(), []string{second}, map[string]int64{one: 3, two: 3})
	assert.Equal(t, map[string]string{one: "dir/a b.dat", two: "two.dat"}, paths)
	run(gitcmd.NewCommand("update-ref", "refs/pull/1/head").AddDynamicArguments(second)) // the size walk reads these commits too
	assert.Equal(t, paths, objectPaths(t.Context(), gitrepo.RepositoryUnmanaged(dir), os.Environ(), []string{second}, map[string]int64{one: 3, two: 3}))

	lines := strings.NewReader("aaa x\x1b.dat\n" + strings.Repeat("bbb other\n", 100000))
	found := map[string]string{}
	require.NoError(t, scanPaths(lines, map[string]int64{"aaa": 1}, found))
	assert.Equal(t, map[string]string{"aaa": "x?.dat"}, found)
	rest, err := io.ReadAll(lines)
	require.NoError(t, err)
	assert.NotEmpty(t, rest, "the walk stops early")

	found = map[string]string{}
	long := "ccc " + strings.Repeat("p", maxPathBytes+100) + "\nddd a\u202eb\n"
	require.NoError(t, scanPaths(strings.NewReader(long), map[string]int64{"ccc": 1, "ddd": 1}, found))
	assert.Len(t, found["ccc"], maxPathBytes)
	assert.Equal(t, "a?b", found["ddd"])
}
