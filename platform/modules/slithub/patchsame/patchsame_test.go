// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package patchsame

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitrepo"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	git.RunGitTests(m)
}

// text is 40 lines with two equal blocks (lines 10 to 16 and 25 to 31), so an edit can move without changing its context.
func text(edit map[int]string) string {
	var b strings.Builder
	for i := 1; i <= 40; i++ {
		line := "line " + strconv.Itoa(i)
		for _, start := range []int{10, 25} {
			if i >= start && i < start+7 {
				line = "block " + strconv.Itoa(i-start)
			}
		}
		if v, ok := edit[i]; ok {
			line = v
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

func TestSame(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "core.autocrlf=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "git %v: %s", args, out)
		return strings.TrimSpace(string(out))
	}
	commit := func(files map[string]string) string {
		for name, content := range files {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644))
			run("add", name)
		}
		run("commit", "-q", "--allow-empty", "-m", "c")
		return run("rev-parse", "HEAD")
	}
	pointer := func(sha string) string {
		run("update-index", "--add", "--cacheinfo", "160000,"+sha+",sub")
		run("commit", "-q", "-m", "sub")
		return run("rev-parse", "HEAD")
	}

	run("init", "-q", "-b", "main")
	base := commit(map[string]string{"f.txt": text(nil), "bin": "\x00one", "other": "x\n"})
	change := map[int]string{12: "changed", 35: "    indented"}
	run("checkout", "-q", "-b", "change")
	commit(map[string]string{"f.txt": text(change), "bin": "\x00two"})
	old := pointer(base)
	run("checkout", "-q", "main")
	newBase := commit(map[string]string{"f.txt": text(map[int]string{2: "line 2\nadded on main"})})

	// onNewBase is a new head: the given files committed on top of the target, then the submodule pointer
	onNewBase := func(edit map[int]string, bin, sub string) string {
		run("checkout", "-q", "-B", "next", newBase)
		content := strings.Replace(text(edit), "line 2\n", "line 2\nadded on main\n", 1)
		commit(map[string]string{"f.txt": content, "bin": bin})
		return pointer(sub)
	}
	same := func(head string) bool {
		got, err := Same(t.Context(), gitrepo.RepositoryUnmanaged(filepath.Join(dir, ".git")), "main", newBase, old, head)
		require.NoError(t, err)
		return got
	}

	assert.True(t, same(onNewBase(change, "\x00two", base)), "pure rebase, the target edits the same file")
	assert.False(t, same(onNewBase(map[int]string{12: "changed", 35: "        indented"}, "\x00two", base)), "whitespace")
	assert.False(t, same(onNewBase(change, "\x00three", base)), "binary content")
	assert.False(t, same(onNewBase(map[int]string{27: "changed", 35: "    indented"}, "\x00two", base)), "hunk moved to an equal block")
	assert.False(t, same(onNewBase(map[int]string{35: "    indented"}, "\x00two", base)), "a line set back to the base content")
	assert.False(t, same(onNewBase(change, "\x00two", newBase)), "submodule pointer moved")

	// a merge of the target into the branch: clean keeps, with an extra edit it does not
	run("checkout", "-q", "-B", "merged", old)
	run("merge", "-q", "--no-edit", "main")
	assert.True(t, same(run("rev-parse", "HEAD")), "clean merge of the target")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "other"), []byte("hidden in the merge\n"), 0o644))
	run("add", "other")
	run("commit", "-q", "--amend", "--no-edit")
	assert.False(t, same(run("rev-parse", "HEAD")), "a merge that hides a change")

	// the target takes over one hunk: the replay is clean and equal, the patch is not the same
	run("checkout", "-q", "main")
	newBase = commit(map[string]string{"f.txt": strings.Replace(text(map[int]string{12: "changed"}), "line 2\n", "line 2\nadded on main\n", 1)})
	assert.False(t, same(onNewBase(change, "\x00two", base)), "a hunk the target took over")

	_, err := Same(t.Context(), gitrepo.RepositoryUnmanaged(filepath.Join(dir, ".git")), "main", newBase, old, strings.Repeat("1", 40))
	assert.Error(t, err, "unknown commit")
}
