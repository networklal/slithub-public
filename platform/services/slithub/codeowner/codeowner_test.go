// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package codeowner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"

	"github.com/dlclark/regexp2/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rule(t *testing.T, pattern string, negative bool, userID int64) *issues_model.CodeOwnerRule {
	re, err := regexp2.Compile("^"+pattern+"$", regexp2.None)
	require.NoError(t, err)
	re.MatchTimeout = 150 * time.Millisecond
	return &issues_model.CodeOwnerRule{Rule: re, Negative: negative, Users: []*user_model.User{{ID: userID}}}
}

func TestDecideLastWins(t *testing.T) { // slithub: BR-REPO-06-015
	a, b := rule(t, ".*[.]txt", false, 1), rule(t, "secure[.]txt", false, 2)
	r, excluded, err := Decide([]*issues_model.CodeOwnerRule{a, b}, "secure.txt")
	require.NoError(t, err)
	assert.False(t, excluded)
	assert.Same(t, b, r)
	r, _, err = Decide([]*issues_model.CodeOwnerRule{a, b}, "other.txt")
	require.NoError(t, err)
	assert.Same(t, a, r)
	r, excluded, err = Decide([]*issues_model.CodeOwnerRule{a, b}, "readme.md")
	require.NoError(t, err)
	assert.Nil(t, r)
	assert.False(t, excluded)
}

func TestDecideNegative(t *testing.T) { // slithub: BR-REPO-06-015
	owner, neg := rule(t, "docs/.*", false, 1), rule(t, "docs/public/.*", true, 2)
	// a matching "!" line excludes
	r, excluded, err := Decide([]*issues_model.CodeOwnerRule{owner, neg}, "docs/public/p.md")
	require.NoError(t, err)
	assert.Nil(t, r)
	assert.True(t, excluded)
	// a "!" line decides only the paths it matches (A-365): a non-matching one leaves the earlier owner
	r, excluded, err = Decide([]*issues_model.CodeOwnerRule{owner, neg}, "docs/a.md")
	require.NoError(t, err)
	assert.False(t, excluded)
	assert.Same(t, owner, r)
	// a path no line matches stays unowned although a "!" line follows
	sec := rule(t, "security/.*", false, 3)
	docs := rule(t, "docs/.*", true, 4)
	r, excluded, err = Decide([]*issues_model.CodeOwnerRule{sec, docs}, "security/x")
	require.NoError(t, err)
	assert.False(t, excluded)
	assert.Same(t, sec, r)
	r, excluded, err = Decide([]*issues_model.CodeOwnerRule{sec, docs}, "free.txt")
	require.NoError(t, err)
	assert.Nil(t, r)
	assert.False(t, excluded)
	// a later "!" line overrides an earlier owner line
	r, excluded, err = Decide([]*issues_model.CodeOwnerRule{neg, owner}, "docs/public/p.md")
	require.NoError(t, err)
	assert.False(t, excluded)
	assert.Same(t, owner, r)
}

func TestMatchNegative(t *testing.T) { // slithub: BR-REPO-06-015
	sec, docs := rule(t, "security/.*", false, 1), rule(t, "docs/.*", true, 2)
	got, complete := Match([]*issues_model.CodeOwnerRule{sec, docs}, []string{"security/x", "free.txt", "docs/d"}, time.Now().Add(time.Minute))
	assert.True(t, complete)
	assert.Equal(t, []*issues_model.CodeOwnerRule{sec}, got, "the owners of a '!' line are not requested for other paths")
}

func TestMatchBudget(t *testing.T) { // slithub: BR-REPO-06-015
	a, b := rule(t, "a[.]txt", false, 1), rule(t, "b[.]txt", false, 2)
	rules := []*issues_model.CodeOwnerRule{a, b}
	got, complete := Match(rules, []string{"b.txt", "a.txt", "c.txt"}, time.Now().Add(time.Minute))
	assert.True(t, complete)
	assert.Equal(t, []*issues_model.CodeOwnerRule{a, b}, got) // file order, distinct
	_, complete = Match(rules, []string{"a.txt"}, time.Now().Add(-time.Second))
	assert.False(t, complete)
}

type repoFixture struct {
	dir string
	t   *testing.T
}

func (f repoFixture) git(args ...string) string {
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = f.dir
	out, err := cmd.CombinedOutput()
	require.NoError(f.t, err, string(out))
	return strings.TrimSpace(string(out))
}

func (f repoFixture) write(name, content string) {
	require.NoError(f.t, os.MkdirAll(filepath.Join(f.dir, filepath.Dir(name)), 0o755))
	require.NoError(f.t, os.WriteFile(filepath.Join(f.dir, name), []byte(content), 0o644))
}

// commit commits on a throw-away branch from main and leaves the commit dangling, like a pushed one.
func (f repoFixture) commit(edit func()) string {
	f.git("checkout", "-q", "-b", "tmp", "main")
	edit()
	f.git("add", "-A")
	f.git("commit", "-q", "-m", "c")
	id := f.git("rev-parse", "HEAD")
	f.git("checkout", "-q", "main")
	f.git("branch", "-q", "-D", "tmp")
	return id
}

func newFixture(t *testing.T, files map[string]string) repoFixture {
	f := repoFixture{dir: t.TempDir(), t: t}
	f.git("init", "-q", "-b", "main")
	for n, c := range files {
		f.write(n, c)
	}
	f.git("add", "-A")
	f.git("commit", "-q", "-m", "base")
	return f
}

func TestRefusePush(t *testing.T) { // slithub: BR-REPO-06-019
	unittest.PrepareTestEnv(t)
	zero := strings.Repeat("0", 40)
	f := newFixture(t, map[string]string{"CODEOWNERS": "secure.txt @user2\n", "secure.txt": "v1", "open.txt": "v1"})
	tip := f.git("rev-parse", "main")

	merge := func() string { // a merge commit that changes the owned file
		f.git("checkout", "-q", "-b", "tmp", "main")
		f.write("secure.txt", "v2")
		f.git("commit", "-q", "-am", "side")
		f.git("checkout", "-q", "main")
		f.git("merge", "-q", "--no-ff", "-m", "merge", "tmp")
		id := f.git("rev-parse", "HEAD")
		f.git("reset", "-q", "--hard", tip)
		f.git("branch", "-q", "-D", "tmp")
		return id
	}()
	delOwners := f.commit(func() { f.git("rm", "-q", "CODEOWNERS"); f.write("secure.txt", "v2") })
	replaceOwners := f.commit(func() { f.write("CODEOWNERS", "nothing.txt @user2\n"); f.write("secure.txt", "v2") })
	replaceOnly := f.commit(func() { f.write("CODEOWNERS", "nothing.txt @user2\n") })
	openOnly := f.commit(func() { f.write("open.txt", "v2") })
	renamed := f.commit(func() { f.git("mv", "secure.txt", "moved.txt") })
	orphan := func() string {
		f.git("checkout", "-q", "--orphan", "o")
		f.write("x.txt", "x")
		f.git("add", "-A")
		f.git("commit", "-q", "-m", "orphan")
		id := f.git("rev-parse", "HEAD")
		f.git("checkout", "-q", "-f", "main")
		f.git("branch", "-q", "-D", "o")
		return id
	}()
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), f.dir)
	require.NoError(t, err)
	defer gitRepo.Close()

	refuse := func(old, newID string) (string, error) {
		return RefusePush(t.Context(), gitRepo, nil, "release", old, newID)
	}
	for name, c := range map[string]struct{ old, newID, want string }{
		"i merge commit changes an owned file":              {tip, merge, "secure.txt"},
		"ii creation removing CODEOWNERS, owned file":       {zero, delOwners, "secure.txt"},
		"iii creation replacing CODEOWNERS, owned file":     {zero, replaceOwners, "secure.txt"},
		"v update changing only an unowned file":            {tip, openOnly, ""},
		"vi update renaming the owned file":                 {tip, renamed, "secure.txt"},
		"viii update replacing CODEOWNERS, no owned change": {tip, replaceOnly, "CODEOWNERS"},
	} {
		got, err := refuse(c.old, c.newID)
		require.NoError(t, err, name)
		assert.Equal(t, c.want, got, name)
	}

	// iv: an orphan history has no branch start, so the push is refused (an error)
	_, err = refuse(zero, orphan)
	assert.Error(t, err)

	// vii: a spent match budget fails closed
	old := matchBudget
	matchBudget = 0
	_, err = refuse(tip, merge)
	matchBudget = old
	assert.ErrorIs(t, err, errBudget)

	var got string
	// x: a file above a cap is unevaluable, and only the parse can fail here (the update changes an unowned file)
	var big strings.Builder
	for i := 0; i <= maxRuleLines; i++ {
		fmt.Fprintf(&big, "f%d.txt @user2\n", i)
	}
	h := newFixture(t, map[string]string{"CODEOWNERS": big.String(), "open.txt": "v1"})
	hTip := h.git("rev-parse", "main")
	hEdit := h.commit(func() { h.write("open.txt", "v2") })
	hRepo, err := git.OpenRepositoryLocal(t.Context(), h.dir)
	require.NoError(t, err)
	defer hRepo.Close()
	_, err = RefusePush(t.Context(), hRepo, nil, "main", hTip, hEdit)
	assert.ErrorIs(t, err, ErrUnevaluable)

	// xi: a "!" line owns no path it does not match
	k := newFixture(t, map[string]string{"CODEOWNERS": "secure.txt @user2\n!docs/.* @user2\n", "open.txt": "v1"})
	kTip := k.git("rev-parse", "main")
	kEdit := k.commit(func() { k.write("open.txt", "v2") })
	kRepo, err := git.OpenRepositoryLocal(t.Context(), k.dir)
	require.NoError(t, err)
	defer kRepo.Close()
	got, err = RefusePush(t.Context(), kRepo, nil, "main", kTip, kEdit)
	require.NoError(t, err)
	assert.Empty(t, got)

	// ix: a base without any CODEOWNERS file; adding .gitea/CODEOWNERS counts as an owned path
	g := newFixture(t, map[string]string{"a.txt": "a"})
	gTip := g.git("rev-parse", "main")
	added := g.commit(func() { g.write(".gitea/CODEOWNERS", "a.txt @user2\n") })
	gRepo, err := git.OpenRepositoryLocal(t.Context(), g.dir)
	require.NoError(t, err)
	defer gRepo.Close()
	got, err = RefusePush(t.Context(), gRepo, nil, "main", gTip, added)
	require.NoError(t, err)
	assert.Equal(t, ".gitea/CODEOWNERS", got)

	// xii: an owner lookup error is unevaluable, so a push that changes an owned file is refused with an error
	oldUser := getUserByName
	getUserByName = func(context.Context, string) (*user_model.User, error) { return nil, errors.New("db") }
	t.Cleanup(func() { getUserByName = oldUser })
	_, err = refuse(tip, merge)
	assert.ErrorIs(t, err, ErrUnevaluable)
}

func TestRefusePushGlob(t *testing.T) { // slithub: BR-REPO-06-015
	unittest.PrepareTestEnv(t)
	f := newFixture(t, map[string]string{"CODEOWNERS": "# syntax: glob\ny.txt @user2\n"})
	tip := f.git("rev-parse", "main")
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), f.dir)
	require.NoError(t, err)
	defer gitRepo.Close()

	for path, want := range map[string]string{"deep/y.txt": "deep/y.txt", "deep/zy.txt": ""} {
		got, err := RefusePush(t.Context(), gitRepo, nil, "release", tip, f.commit(func() { f.write(path, "v") }))
		require.NoError(t, err, path)
		assert.Equal(t, want, got, path)
	}
}
