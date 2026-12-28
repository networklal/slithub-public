// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	git_model "gitea.dev/models/git"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	git_service "gitea.dev/services/git"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/repository/files"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pathRepo opens a repository by absolute path.
type pathRepo string

func (p pathRepo) GitRepoManagedID() string { return "test:" + string(p) }
func (p pathRepo) GitRepoLocation() string  { return string(p) }
func (p pathRepo) LogString() string        { return string(p) }

// authoring is a working copy that builds a history; bare() clones it to a bare repository and opens that.
type authoring struct {
	t   *testing.T
	dir string
}

func newAuthoring(t *testing.T) *authoring {
	a := &authoring{t: t, dir: t.TempDir()}
	a.git("init", "-q", "-b", "master", ".")
	return a
}

func (a *authoring) git(args ...string) string {
	a.t.Helper()
	c := exec.Command("git", args...)
	c.Dir = a.dir
	c.Env = append(c.Environ(), "GIT_AUTHOR_NAME=Ann", "GIT_AUTHOR_EMAIL=ann@example.com", "GIT_COMMITTER_NAME=Ann", "GIT_COMMITTER_EMAIL=ann@example.com")
	out, err := c.CombinedOutput()
	require.NoError(a.t, err, string(out))
	return strings.TrimSpace(string(out))
}

// commit writes the file and commits it; it returns the commit ID.
func (a *authoring) commit(file, content, msg string) string {
	a.t.Helper()
	require.NoError(a.t, os.WriteFile(filepath.Join(a.dir, file), []byte(content), 0o644))
	a.git("add", file)
	a.git("commit", "-q", "-m", msg)
	return a.git("rev-parse", "HEAD")
}

// bare clones the history into dst (a bare repository) and opens it.
func (a *authoring) bare(dst string) *git.Repository {
	a.t.Helper()
	require.NoError(a.t, os.RemoveAll(dst))
	a.git("clone", "-q", "--bare", ".", dst)
	g, err := git.OpenRepository(a.t.Context(), pathRepo(dst))
	require.NoError(a.t, err)
	a.t.Cleanup(func() { g.Close() })
	return g
}

// slithub: BR-REPO-02-053
func TestValidSHA(t *testing.T) {
	for _, ok := range []string{"abcd", "0123456789abcdef", strings.Repeat("a", 64)} {
		assert.True(t, ValidSHA(ok), ok)
	}
	for _, bad := range []string{"main", "-x", "abc", strings.Repeat("a", 65), "ABCD", "abcd/", "", "abcd\n"} {
		assert.False(t, ValidSHA(bad), bad)
	}
	assert.Equal(t, "sha must be a commit ID", ErrBadSHA{}.Error())
}

// slithub: BR-REPO-02-052
func TestBlameRanges(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	a := newAuthoring(t)
	first := a.commit("b.txt", "line1\nline2-original\nline3\nline4-original\n", "create")
	second := a.commit("b.txt", "line1\nline2-changed\nline3\nline4-original\n", "change line 2")
	third := a.commit("b.txt", "line1\nline2-changed\nline3\nline4-changed\n", "change line 4")
	a.commit("bin.dat", "a\x00b\x00c", "binary")
	g := a.bare(filepath.Join(t.TempDir(), "r.git"))
	ctx := t.Context()
	head, err := g.GetCommit(ctx, "master")
	require.NoError(t, err)
	format := git.ObjectFormatFromName("sha1")
	perm, err := access_model.GetDoerRepoPermission(ctx, repo1, user2)
	require.NoError(t, err)
	blame := func(path string) error {
		entry, err := head.GetTreeEntryByPath(ctx, g, path)
		require.NoError(t, err)
		res, err := Blame(ctx, perm, g, g, head, format, entry, path)
		if err == nil {
			assert.Equal(t, head.ID.String(), res.Ref)
			assert.Equal(t, path, res.Path)
			lines, next := 0, 1
			var shas []string
			for _, r := range res.Ranges {
				assert.Equal(t, next, r.StartLine, "ranges follow one another")
				next += r.Lines
				lines += r.Lines
				for range r.Lines {
					shas = append(shas, r.SHA)
				}
				assert.Equal(t, "Ann", r.AuthorName)
				assert.Equal(t, "ann@example.com", r.AuthorEmail)
				assert.Regexp(t, `^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`, r.AuthoredDate)
			}
			assert.Equal(t, 4, lines, "every line once")
			assert.Equal(t, []string{first, second, first, third}, shas)
			assert.Equal(t, "change line 2\n", res.Ranges[1].Message)
		}
		return err
	}
	require.NoError(t, blame("b.txt"))
	assert.ErrorIs(t, blame("bin.dat"), ErrNotText)

	// a caller without code read access gets 404 (R5)
	entry, err := head.GetTreeEntryByPath(ctx, g, "b.txt")
	require.NoError(t, err)
	_, err = Blame(ctx, access_model.Permission{}, g, g, head, format, entry, "b.txt")
	assert.ErrorIs(t, err, util.ErrNotExist)

	old := setting.UI.MaxDisplayFileSize
	setting.UI.MaxDisplayFileSize = 10
	t.Cleanup(func() { setting.UI.MaxDisplayFileSize = old })
	assert.ErrorIs(t, blame("b.txt"), ErrTooLarge)
}

// slithub: BR-REPO-02-051
func TestMergeBase(t *testing.T) {
	a := newAuthoring(t)
	x := a.commit("f.txt", "x\n", "x")
	a.git("checkout", "-q", "-b", "side")
	side := a.commit("s.txt", "s\n", "side")
	a.git("checkout", "-q", "master")
	main := a.commit("m.txt", "m\n", "main")
	a.git("checkout", "-q", "--orphan", "lone")
	a.git("rm", "-rfq", ".")
	lone := a.commit("l.txt", "l\n", "lone")
	g := a.bare(filepath.Join(t.TempDir(), "r.git"))
	ci := func(sep, base, head string) *git_service.CompareInfo {
		return &git_service.CompareInfo{HeadGitRepo: g, CompareSeparator: sep, BaseCommitID: base, HeadCommitID: head}
	}
	three := ci("...", main, side)
	three.CompareBase = x // GetCompareInfo fills it for three dots
	assert.Equal(t, x, MergeBase(t.Context(), three))
	assert.Equal(t, x, MergeBase(t.Context(), ci("..", main, side)))
	unrelated := ci("...", main, lone) // CompareBase is empty for unrelated histories
	assert.Empty(t, MergeBase(t.Context(), unrelated))
	assert.Empty(t, MergeBase(t.Context(), ci("..", main, lone)))
}

// slithub: BR-REPO-02-053
func TestCherryPickDefaultMessage(t *testing.T) {
	id := strings.Repeat("a", 40)
	c := &git.Commit{ID: git.MustIDFromString(id), CommitMessage: git.CommitMessage{MessageRaw: "the title\n\nthe body\n"}}
	assert.Equal(t, "the title\n\nthe body\n\n(cherry picked from commit "+id+")", defaultMessage(c, false))
	assert.Equal(t, "Revert \"the title\"\n\nThis reverts commit "+id+".", defaultMessage(c, true))
}

// slithub: BR-REPO-02-053
func TestIsTypedFileError(t *testing.T) {
	rejected := &git.ErrPushRejected{Message: "no"}
	assert.True(t, isTypedFileError(rejected))
	assert.True(t, isTypedFileError(fmt.Errorf("wrapped: %w", rejected)))
	assert.True(t, isTypedFileError(files.ErrUserCannotCommit{UserName: "u"}))
	assert.True(t, isTypedFileError(git_model.ErrBranchAlreadyExists{BranchName: "b"}))
	assert.True(t, isTypedFileError(git_model.ErrBranchNotExist{BranchName: "b"}))
	assert.True(t, isTypedFileError(util.ErrNotExist))
	assert.False(t, isTypedFileError(errors.New("failed to merge due to conflicts")))
	assert.False(t, isTypedFileError(fmt.Errorf("failed to three-way merge x onto y: %w", errors.New("boom"))))
}

// slithub: BR-REPO-02-051
func TestContributorsSort(t *testing.T) {
	stats := map[string]*repo_service.ContributorData{
		"total":       {Name: "Total", TotalCommits: 9},
		"b@x.example": {Name: "Bob", TotalCommits: 2, AvatarLink: "http://x.example/a", HomeLink: "http://x.example/bob"},
		"a@x.example": {Name: "Ann", TotalCommits: 2},
		"c@x.example": {Name: "Cy", TotalCommits: 5},
	}
	list := contributorList(t.Context(), stats)
	var names []string
	for _, c := range list {
		names = append(names, c.Name)
	}
	assert.Equal(t, []string{"Cy", "Ann", "Bob"}, names, "by commits descending, then name; no total")
	assert.Equal(t, "http://x.example/bob", list[2].HTMLURL)
}

// slithub: BR-REPO-02-051
func TestChangelogCap(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	a := newAuthoring(t)
	a.commit("f.txt", "0\n", "zero")
	a.git("tag", "v1")
	a.commit("f.txt", "1\n", "one")
	a.commit("f.txt", "2\n", "two")
	a.commit("f.txt", "3\n", "three")
	a.git("tag", "v2")
	g := a.bare(filepath.Join(t.TempDir(), "r.git"))
	ctx := t.Context()
	perm, err := access_model.GetDoerRepoPermission(ctx, repo1, user2)
	require.NoError(t, err)

	_, err = changelog(ctx, perm, repo1, g, "v1", "v2", 2)
	assert.Equal(t, ErrRangeTooLarge{Max: 2}, err)
	assert.Equal(t, "changelog range holds more than 2 commits", err.Error())
	notes, err := changelog(ctx, perm, repo1, g, "v1", "v2", 3)
	require.NoError(t, err)
	assert.NotEmpty(t, notes)
	_, err = changelog(ctx, perm, repo1, g, "", "v2", 3)
	assert.Equal(t, ErrMissingRefs{}, err)
	_, err = changelog(ctx, perm, repo1, g, "nope", "v2", 3)
	assert.ErrorIs(t, err, util.ErrNotExist)
	_, err = changelog(ctx, perm, repo1, g, "-x", "v2", 3)
	assert.ErrorIs(t, err, util.ErrNotExist)
	_, err = changelog(ctx, perm, repo1, g, "v1\nHEAD", "v2", 3) // H8: a control character never reaches cat-file stdin
	assert.ErrorIs(t, err, util.ErrNotExist)

	// a caller without change-request access gets 404 before any parameter check
	_, err = changelog(ctx, access_model.Permission{}, repo1, g, "", "", 3)
	assert.ErrorIs(t, err, util.ErrNotExist)
}

// slithub: BR-REPO-02-051
func TestPageOverflow(t *testing.T) { // M4
	assert.Empty(t, Page(make([]int, 3), math.MaxInt, 50))
	assert.Empty(t, Page(make([]int, 3), 2, 50))
	assert.Len(t, Page(make([]int, 3), 1, 50), 3)
	assert.Len(t, Page(make([]int, 120), 3, 50), 20)
}

// slithub: BR-REPO-02-051
func TestContributorsEmptyRepo(t *testing.T) { // M8
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := *unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	perm, err := access_model.GetDoerRepoPermission(t.Context(), &repo, user2)
	require.NoError(t, err)
	repo.IsEmpty = true // in memory only: the stats call is never reached
	list, err := Contributors(t.Context(), nil, perm, &repo)
	require.NoError(t, err)
	assert.Empty(t, list)
}

// slithub: BR-REPO-02-053
func TestCherryPickConflict(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	reader := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	// replace the fixture repository's history by one with a conflicting pair of changes
	a := newAuthoring(t)
	a.commit("c.txt", "base\n", "add c")
	a.git("checkout", "-q", "-b", "src")
	srcChange := a.commit("c.txt", "src\n", "src change")
	cleanChange := a.commit("ok.txt", "ok\n", "clean change")
	a.git("checkout", "-q", "master")
	a.commit("c.txt", "main2\n", "main change")
	g := a.bare(filepath.Join(setting.RepoRootPath, filepath.FromSlash(repo1.GitRepoLocation())))
	ctx := reqctx.NewRequestContextForTest(t)
	tip := func() string {
		c, err := g.GetBranchCommit(ctx, "master")
		require.NoError(t, err)
		return c.ID.String()
	}
	before := tip()
	perm, err := access_model.GetDoerRepoPermission(ctx, repo1, owner)
	require.NoError(t, err)
	opts := func() *files.ApplyDiffPatchOptions {
		return &files.ApplyDiffPatchOptions{OldBranch: "master", Committer: &files.IdentityOptions{}, Author: &files.IdentityOptions{}, Dates: &files.CommitDateOptions{}}
	}

	_, err = CherryPick(ctx, owner, perm, repo1, g, srcChange, false, opts())
	assert.Equal(t, ErrConflict{Branch: "master"}, err)
	assert.Equal(t, before, tip(), "a refused cherry-pick writes nothing")

	_, err = CherryPick(ctx, owner, perm, repo1, g, "main", false, opts())
	assert.Equal(t, ErrBadSHA{}, err)
	_, err = CherryPick(ctx, owner, perm, repo1, g, strings.Repeat("0", 40), false, opts())
	assert.ErrorIs(t, err, util.ErrNotExist)

	// a doer without write permission gets the permission error, not a conflict
	readPerm, err := access_model.GetDoerRepoPermission(ctx, repo1, reader)
	require.NoError(t, err)
	_, err = CherryPick(ctx, reader, readPerm, repo1, g, cleanChange, false, opts())
	assert.True(t, files.IsErrUserCannotCommit(err), "%v", err)
	assert.False(t, errors.As(err, new(ErrConflict)))
	assert.Equal(t, before, tip())
}

// blameFile blames path at the head of a bare clone of a's history as a reader of repository 1.
func blameFile(t *testing.T, a *authoring, path string) (*api.SlithubBlame, error) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	g := a.bare(filepath.Join(t.TempDir(), "r.git"))
	ctx := t.Context()
	head, err := g.GetCommit(ctx, "master")
	require.NoError(t, err)
	perm, err := access_model.GetDoerRepoPermission(ctx, repo1, user2)
	require.NoError(t, err)
	entry, err := head.GetTreeEntryByPath(ctx, g, path)
	require.NoError(t, err)
	return Blame(ctx, perm, g, g, head, git.ObjectFormatFromName("sha1"), entry, path)
}

// numbered is a file of n lines "l<i>" with a trailing newline.
func numbered(n int) string {
	var b strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, "l%d\n", i)
	}
	return b.String()
}

// slithub: BR-REPO-02-052
func TestBlameLineCap(t *testing.T) {
	a := newAuthoring(t)
	a.commit("big.txt", numbered(MaxBlameLines+1), "big")
	a.commit("cap.txt", numbered(MaxBlameLines), "cap")
	res, err := blameFile(t, a, "big.txt")
	assert.ErrorIs(t, err, ErrTooManyLines)
	assert.Nil(t, res)
	res, err = blameFile(t, a, "cap.txt") // control: exactly the cap is blamed
	require.NoError(t, err)
	lines := 0
	for _, r := range res.Ranges {
		lines += r.Lines
	}
	assert.Equal(t, MaxBlameLines, lines)
}

// slithub: BR-REPO-02-052
func TestBlameMessageCap(t *testing.T) {
	a := newAuthoring(t)
	// a rune of two bytes straddles byte 4096 of the long message
	long := "long-subject\n\n" + strings.Repeat("b", MaxBlameMessageBytes-len("long-subject\n\n")-1) + "\u00e9" + strings.Repeat("c", 2000)
	require.Greater(t, len(long), MaxBlameMessageBytes)
	a.commit("m.txt", "from-long\n", long)
	a.commit("m.txt", "from-long\nfrom-short\n", "short-subject\n\nbody")
	res, err := blameFile(t, a, "m.txt")
	require.NoError(t, err)
	require.Len(t, res.Ranges, 2)
	cut := res.Ranges[0].Message
	assert.LessOrEqual(t, len(cut), MaxBlameMessageBytes)
	assert.True(t, utf8.ValidString(cut))
	assert.True(t, strings.HasPrefix(cut, "long-subject"))
	assert.Greater(t, len(cut), MaxBlameMessageBytes-4, "cut back by a rune, not by the whole message")
	assert.Equal(t, "short-subject\n\nbody\n", res.Ranges[1].Message) // control: whole
	assert.Equal(t, "a", TruncateUTF8("a\u00e9", 2))
	assert.Equal(t, "a\u00e9", TruncateUTF8("a\u00e9", 3))
}

// slithub: BR-REPO-02-052
func TestBlameTimeout(t *testing.T) {
	a := newAuthoring(t)
	a.commit("t.txt", numbered(50), "t")
	t.Cleanup(test.MockVariableValue(&blameTimeout, time.Nanosecond))
	res, err := blameFile(t, a, "t.txt")
	assert.ErrorIs(t, err, ErrBlameTimeout)
	assert.Nil(t, res)

	blameTimeout = 10 * time.Second // control: the default
	res, err = blameFile(t, a, "t.txt")
	require.NoError(t, err)
	assert.NotEmpty(t, res.Ranges)
}

// TestBlameTimeoutInCommitLoad (X18b H6, SEC-05): the commit loads are not cut by the blame deadline themselves, so the
// loop stops at the deadline: after the first stalled load no second commit is loaded.
// slithub: BR-REPO-02-052
func TestBlameTimeoutInCommitLoad(t *testing.T) {
	a := newAuthoring(t)
	a.commit("c.txt", "one\n", "first")
	a.commit("c.txt", "one\ntwo\n", "second")
	t.Cleanup(test.MockVariableValue(&blameTimeout, 2*time.Second))
	real := getCommit
	calls := 0
	t.Cleanup(test.MockVariableValue(&getCommit, func(ctx context.Context, r *git.Repository, sha string) (*git.Commit, error) {
		calls++
		if calls == 1 {
			<-ctx.Done()
		}
		return real(context.Background(), r, sha)
	}))
	res, err := blameFile(t, a, "c.txt")
	assert.ErrorIs(t, err, ErrBlameTimeout)
	assert.Nil(t, res)
	assert.Equal(t, 1, calls)
}
