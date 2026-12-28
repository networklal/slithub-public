// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package prtemplate

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func repoWith(t *testing.T, files map[string]string) (*git.Repository, *git.Commit) {
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	run("init", "-q", "-b", "main")
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	}
	run("add", "-A")
	run("commit", "-q", "--allow-empty", "-m", "c")
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), dir)
	require.NoError(t, err)
	t.Cleanup(func() { gitRepo.Close() })
	commit, err := gitRepo.GetBranchCommit(t.Context(), "main")
	require.NoError(t, err)
	return gitRepo, commit
}

func TestList(t *testing.T) {
	files := map[string]string{
		".gitea/PULL_REQUEST_TEMPLATE/bravo.md":        "B",
		".gitea/PULL_REQUEST_TEMPLATE/alpha.md":        "gitea",
		".gitea/PULL_REQUEST_TEMPLATE/notes.txt":       "n",
		".gitea/PULL_REQUEST_TEMPLATE/sub/deep.md":     "d",
		".github/PULL_REQUEST_TEMPLATE/alpha.md":       "github",
		"pull_request_template/charlie.md":             "C",
		"docs/PULL_REQUEST_TEMPLATE/not-a-template.md": "x",
	}
	for i := range maxTemplatesPerDir + 5 {
		files[fmt.Sprintf(".github/pull_request_template/m%02d.md", i)] = "m"
	}
	gitRepo, commit := repoWith(t, files)
	list, err := List(t.Context(), gitRepo, commit)
	require.NoError(t, err)
	require.Len(t, list, 3+maxTemplatesPerDir)
	assert.Equal(t, Entry{"alpha", ".gitea/PULL_REQUEST_TEMPLATE/alpha.md"}, list[0])
	assert.Equal(t, Entry{"bravo", ".gitea/PULL_REQUEST_TEMPLATE/bravo.md"}, list[1])
	assert.Equal(t, "charlie", list[2].Name)
}

func TestCandidates(t *testing.T) {
	base := []string{"a.md", "b.md"}
	assert.Equal(t, base, Candidates(base, nil))
	assert.Equal(t, []string{"a.md", "b.md", "d/only.md"}, Candidates(base, []Entry{{"only", "d/only.md"}}))
	assert.Equal(t, base, Candidates(base, []Entry{{"x", "d/x.md"}, {"y", "d/y.md"}}))
}

func TestAutoContent(t *testing.T) {
	gitRepo, commit := repoWith(t, map[string]string{".gitea/PULL_REQUEST_TEMPLATE/only.md": "the only one\n"})
	got, err := AutoContent(t.Context(), gitRepo, commit)
	require.NoError(t, err)
	assert.Equal(t, "the only one", strings.TrimSpace(got))
}

func TestSubstitute(t *testing.T) {
	vars := map[string]string{"source_branch": "feat", "all_commits": "* fix %{source_branch}"}
	assert.Equal(t, "* fix %{source_branch} from feat %{x}", Substitute("%{all_commits} from %{source_branch} %{x}", vars))
	assert.Equal(t, "plain", Substitute("plain", vars))

	big := map[string]string{"all_commits": strings.Repeat("x", 64<<10)}
	got := Substitute(strings.Repeat("%{all_commits}", 100), big)
	assert.LessOrEqual(t, len(got), maxFilledText)
	assert.Contains(t, got, "%{all_commits}")
}

func TestVars(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	commit := func(msg, name, email string, parents int) *git.Commit {
		return &git.Commit{
			CommitMessage: git.CommitMessage{MessageRaw: msg + "\n"},
			Author:        &git.Signature{Name: name, Email: email, When: time.Now()},
			Parents:       make([]git.ObjectID, parents),
		}
	}
	commits := []*git.Commit{ // newest first
		commit("c3", "Own", strings.ToUpper(doer.Email), 1),
		commit("c2\n\nbody\n\nFixes #7, closes #7, see #8, closes other/repo#9", "Ann", "ann@example.com", 1),
		commit("merge", "Merger", "m@example.com", 2),
		commit("c1", "Ann again", "ANN@example.com", 1),
	}
	vars, err := Vars(t.Context(), doer, "s", "d", commits, "default title")
	require.NoError(t, err)
	assert.Equal(t, "c1", vars["first_commit"])
	assert.Equal(t, "* c1\n\n* c2\n\nbody\n\nFixes #7, closes #7, see #8, closes other/repo#9\n\n* c3", vars["all_commits"])
	assert.True(t, strings.HasPrefix(vars["first_multiline_commit"], "c2\n\nbody"))
	assert.Equal(t, "Co-authored-by: Ann again <ANN@example.com>", vars["co_authored_by"])
	assert.Equal(t, "Closes #7", vars["closes_issue"])
	assert.Equal(t, "s", vars["source_branch"])
	assert.Equal(t, "d", vars["target_branch"])

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyPullsTemplateCommitLimit, Value: int64(2)}})
	defer registry.Replace(nil)
	vars, err = Vars(t.Context(), doer, "s", "d", commits, "default title")
	require.NoError(t, err)
	assert.Equal(t, "c2\n\nbody\n\nFixes #7, closes #7, see #8, closes other/repo#9", vars["first_commit"])
	assert.NotContains(t, vars["all_commits"], "* c1")

	// merge commits are dropped before the cap, so three still reach c1
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyPullsTemplateCommitLimit, Value: int64(3)}})
	vars, err = Vars(t.Context(), doer, "s", "d", commits, "default title")
	require.NoError(t, err)
	assert.Equal(t, "c1", vars["first_commit"])

	vars, err = Vars(t.Context(), doer, "s", "d", commits[:1], "default title")
	require.NoError(t, err)
	assert.Equal(t, "default title", vars["first_multiline_commit"])

	// a long message is not read for references; the short commit still is
	vars, err = Vars(t.Context(), doer, "s", "d", []*git.Commit{
		commit("Fixes #9\n\n"+strings.Repeat("x", maxScannedMessage), "Ann", "ann@example.com", 1),
		commit("Fixes #7", "Ann", "ann@example.com", 1),
	}, "default title")
	require.NoError(t, err)
	assert.Equal(t, "Closes #7", vars["closes_issue"])

	// all messages together are read up to maxFilledText: the oldest come first, what is past the total is not read
	full := func(start string) *git.Commit { // the helper adds the newline that Vars trims
		return commit(start+strings.Repeat("x", maxScannedMessage-len(start)), "Ann", "ann@example.com", 1)
	}
	many := []*git.Commit{commit("Fixes #9", "Ann", "ann@example.com", 1)} // newest
	for range maxFilledText/maxScannedMessage - 1 {
		many = append(many, full(""))
	}
	many = append(many, full("Fixes #7\n\n"))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyPullsTemplateCommitLimit, Value: int64(len(many))}})
	vars, err = Vars(t.Context(), doer, "s", "d", many, "default title")
	require.NoError(t, err)
	assert.Equal(t, "Closes #7", vars["closes_issue"])
}
