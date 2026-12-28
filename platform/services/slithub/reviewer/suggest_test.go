// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testRepo is a work tree whose commits carry the e-mail of a fixture user.
type testRepo struct {
	t    *testing.T
	dir  string
	tick int
}

func newTestRepo(t *testing.T) *testRepo {
	r := &testRepo{t: t, dir: t.TempDir()}
	r.git(nil, "init", "-q", "-b", "main")
	return r
}

func (r *testRepo) git(extraEnv []string, args ...string) string {
	cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	require.NoError(r.t, err, string(out))
	return strings.TrimSpace(string(out))
}

func (r *testRepo) write(name string, lines []string) {
	require.NoError(r.t, os.MkdirAll(filepath.Dir(filepath.Join(r.dir, name)), 0o755))
	require.NoError(r.t, os.WriteFile(filepath.Join(r.dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o644))
}

// commit commits everything as fixture user uid, one minute after the previous commit.
func (r *testRepo) commit(uid int64) {
	r.tick++
	when := fmt.Sprintf("%d +0000", 1700000000+60*r.tick)
	mail := fmt.Sprintf("user%d@example.com", uid)
	r.git(nil, "add", "-A")
	r.git([]string{"GIT_AUTHOR_NAME=u", "GIT_AUTHOR_EMAIL=" + mail, "GIT_COMMITTER_NAME=u", "GIT_COMMITTER_EMAIL=" + mail, "GIT_AUTHOR_DATE=" + when, "GIT_COMMITTER_DATE=" + when}, "commit", "-q", "-m", "c")
}

func numbered(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("line %d", i+1)
	}
	return out
}

// pullRequest makes the head ref refs/pull/1/head from the current HEAD and returns the change request on the
// commit mergeBase.
func (r *testRepo) pullRequest(mergeBase string) (*git.Repository, *issues_model.PullRequest) {
	r.git(nil, "update-ref", "refs/pull/1/head", "HEAD")
	repo, err := git.OpenRepositoryLocal(r.t.Context(), r.dir)
	require.NoError(r.t, err)
	r.t.Cleanup(func() { repo.Close() })
	return repo, &issues_model.PullRequest{ID: 1, Index: 1, MergeBase: mergeBase}
}

func users(t *testing.T, ids ...int64) []*user_model.User {
	out := make([]*user_model.User, len(ids))
	for i, id := range ids {
		out[i] = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
	}
	return out
}

// linesRepo: user 2 wrote a.txt, user 4 changed line 4, user 5 line 3, user 8 lines 6 to 10; the change request
// edits lines 2 to 4.
func linesRepo(t *testing.T) (*git.Repository, *issues_model.PullRequest) {
	r := newTestRepo(t)
	lines := numbered(10)
	r.write("a.txt", lines)
	r.commit(2)
	lines[3] = "A"
	r.write("a.txt", lines)
	r.commit(4)
	lines[2] = "V"
	r.write("a.txt", lines)
	r.commit(5)
	for i := 5; i < 10; i++ {
		lines[i] = "Y"
	}
	r.write("a.txt", lines)
	r.commit(8)
	base := r.git(nil, "rev-parse", "HEAD")
	r.git(nil, "checkout", "-q", "-b", "pr")
	for i := 1; i < 4; i++ {
		lines[i] = "P"
	}
	r.write("a.txt", lines)
	r.commit(12)
	return r.pullRequest(base)
}

func TestSuggest(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())

	t.Run("lines, not files; candidates only", func(t *testing.T) {
		repo, pr := linesRepo(t)
		// user 8 last changed the file but no touched line; user 4 changed a touched line but is no candidate
		ids, err := Suggest(t.Context(), repo, pr, users(t, 2, 5, 8))
		require.NoError(t, err)
		assert.Equal(t, []int64{5, 2}, ids) // one line each; user 5 is the later author
	})

	t.Run("at most five, the five with most lines", func(t *testing.T) {
		r := newTestRepo(t)
		lines := numbered(7)
		r.write("c.txt", lines)
		r.commit(13)
		for _, step := range []struct {
			uid        int64
			from, till int
		}{{2, 0, 2}, {4, 2, 3}, {5, 3, 4}, {8, 4, 5}, {10, 5, 6}, {12, 6, 7}} {
			for i := step.from; i < step.till; i++ {
				lines[i] = fmt.Sprintf("u%d", step.uid)
			}
			r.write("c.txt", lines)
			r.commit(step.uid)
		}
		base := r.git(nil, "rev-parse", "HEAD")
		r.git(nil, "checkout", "-q", "-b", "pr")
		for i := range lines {
			lines[i] = "P"
		}
		r.write("c.txt", lines)
		r.commit(13)
		repo, pr := r.pullRequest(base)
		ids, err := Suggest(t.Context(), repo, pr, users(t, 2, 4, 5, 8, 10, 12))
		require.NoError(t, err)
		assert.Equal(t, []int64{2, 12, 10, 8, 5}, ids) // user 4, the earliest single line, is cut
	})

	t.Run("only maxSuggestFiles files are read", func(t *testing.T) {
		r := newTestRepo(t)
		for i := 1; i <= maxSuggestFiles+1; i++ {
			r.write(fmt.Sprintf("f%02d.txt", i), []string{"x"})
		}
		r.commit(2)
		r.write(fmt.Sprintf("f%02d.txt", maxSuggestFiles+1), []string{"y"}) // the 21st file, last changed by user 12
		r.commit(12)
		base := r.git(nil, "rev-parse", "HEAD")
		r.git(nil, "checkout", "-q", "-b", "pr")
		for i := 1; i <= maxSuggestFiles+1; i++ {
			r.write(fmt.Sprintf("f%02d.txt", i), []string{"z"})
		}
		r.commit(13)
		repo, pr := r.pullRequest(base)
		ids, err := Suggest(t.Context(), repo, pr, users(t, 2, 12))
		require.NoError(t, err)
		assert.Equal(t, []int64{2}, ids)
	})

	t.Run("a done context gives no suggestions and no error", func(t *testing.T) {
		repo, pr := linesRepo(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		ids, err := Suggest(ctx, repo, pr, users(t, 2, 5))
		require.NoError(t, err)
		assert.Empty(t, ids)
	})
}

func TestParseTouchedContentLine(t *testing.T) {
	diff := "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -3,2 +3,1 @@\n--- a/c.txt\n-gone\n+new\n@@ -9 +9 @@\n-q\n+r\n" +
		"diff --git a/b.txt b/b.txt\n--- a/b.txt\n+++ b/b.txt\n@@ -7 +7 @@\n-x\n+y\n"
	files, order := parseTouched(diff)
	assert.Equal(t, []string{"a.txt", "b.txt"}, order)
	assert.Equal(t, []lineRange{{3, 2}, {9, 1}}, files["a.txt"]) // a content line "--- a/c.txt" opens no file
	assert.Equal(t, []lineRange{{7, 1}}, files["b.txt"])
}

func TestSuggestLiteralPathspecAndEmptyDiff(t *testing.T) {
	r := newTestRepo(t)
	r.write("a.txt", []string{"x"})
	r.commit(2)
	r.write("keep.txt", []string{"x"})
	r.write("*", []string{"x"})
	r.commit(4)
	base := r.git(nil, "rev-parse", "HEAD")
	r.git(nil, "checkout", "-q", "-b", "pr")
	r.write("*", []string{"y"}) // the star file only; keep.txt must not be read as a match of "*"
	r.write("a.txt", []string{"y"})
	r.write(":(exclude)a.txt", []string{"z"}) // as a pathspec this would drop a.txt from the diff
	r.commit(13)
	repo, pr := r.pullRequest(base)
	names, _, runErr := gitcmd.NewCommand("diff", "-U0", "--no-color").AddDynamicArguments(pr.MergeBase, pr.GetGitHeadRefName()).
		AddDashesAndList(":(literal)*").WithRepo(repo).RunStdString(t.Context())
	require.NoError(t, runErr)
	assert.NotContains(t, names, "keep.txt")
	ids, err := suggest(t.Context(), repo, pr, users(t, 2, 4)) // a non-literal pathspec would lose user 2 (a.txt)
	require.NoError(t, err)
	assert.ElementsMatch(t, []int64{2, 4}, ids)

	r.git(nil, "checkout", "-q", "-b", "same", base)
	repo, pr = r.pullRequest(base)
	ids, err = suggest(t.Context(), repo, pr, users(t, 2)) // the internal path: no git error swallowed
	require.NoError(t, err)
	assert.Empty(t, ids)
}
