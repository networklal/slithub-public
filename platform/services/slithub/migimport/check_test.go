// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migimport // slithub: BR-MIG-04-005

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/globallock"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const other = "other@example.com"

// bare makes an empty bare repository in dir.
func bare(t *testing.T, dir string) string {
	require.NoError(t, exec.Command("git", "init", "-q", "--bare", "--initial-branch=main", dir).Run())
	return dir
}

// commit adds an empty commit on main and returns its SHA.
func commit(t *testing.T, dir, author, committer string) string {
	run := func(env []string, args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.Output()
		require.NoError(t, err, args)
		return strings.TrimSpace(string(out))
	}
	tree := run(nil, "mktree")
	args := []string{"commit-tree", tree, "-m", "c"}
	if parent, err := exec.Command("git", "-C", dir, "rev-parse", "-q", "--verify", "refs/heads/main").Output(); err == nil {
		args = append(args, "-p", strings.TrimSpace(string(parent)))
	}
	sha := run([]string{"GIT_AUTHOR_NAME=a", "GIT_COMMITTER_NAME=c", "GIT_AUTHOR_EMAIL=" + author, "GIT_COMMITTER_EMAIL=" + committer}, args...)
	run(nil, "update-ref", "refs/heads/main", sha)
	return sha
}

// private is a user with a hidden address and the push block on.
func private(t *testing.T) (*user_model.User, func()) {
	require.NoError(t, unittest.PrepareTestDatabase())
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	u.KeepEmailPrivate = true
	return u, test.MockVariableValue(&pushBlock, func(context.Context, int64) (bool, error) { return true, nil })
}

func TestPrivateAddressCommits(t *testing.T) {
	u, restore := private(t)
	defer restore()
	ctx := t.Context()
	code, wiki := bare(t, t.TempDir()), bare(t, t.TempDir())
	hit, err := PrivateAddressCommits(ctx, u, code, "")
	require.NoError(t, err)
	assert.Nil(t, hit, "an empty repository")

	a := commit(t, code, strings.ToUpper(u.Email), other)
	c := commit(t, code, other, u.Email)
	both := commit(t, code, u.Email, u.Email)
	// the no-reply address is also stored on the account: it still is no hit
	require.NoError(t, db.Insert(ctx, &user_model.EmailAddress{UID: u.ID, Email: u.GetPlaceholderEmail(), LowerEmail: strings.ToLower(u.GetPlaceholderEmail()), IsActivated: true}))
	commit(t, code, u.GetPlaceholderEmail(), other)
	w := commit(t, wiki, u.Email, u.Email)
	hit, err = PrivateAddressCommits(ctx, u, code, wiki)
	require.NoError(t, err)
	require.NotNil(t, hit)
	assert.ElementsMatch(t, []Hit{{a, "author"}, {c, "committer"}, {both, "author and committer"}}, hit.Hits[:3])
	assert.Equal(t, Hit{w, "wiki author and committer"}, hit.Hits[3])
	assert.Zero(t, hit.More)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: "import.private_email_report_max", Value: int64(2)}})
	hit, err = PrivateAddressCommits(ctx, u, code, wiki)
	registry.Replace(nil)
	require.NoError(t, err)
	assert.Len(t, hit.Hits, 2, "one cap over both histories")
	assert.Equal(t, 2, hit.More)

	commit(t, code, strings.Repeat("x", 70*1024)+"@example.com", other)
	_, err = PrivateAddressCommits(ctx, u, code, "")
	assert.Error(t, err, "an over-long line is an error of the check")
}

func TestGateOff(t *testing.T) {
	u, restore := private(t)
	defer restore()
	code := bare(t, t.TempDir())
	commit(t, code, u.Email, u.Email)
	u.KeepEmailPrivate = false
	hit, err := PrivateAddressCommits(t.Context(), u, code, "")
	require.NoError(t, err)
	assert.Nil(t, hit)
	u.KeepEmailPrivate = true
	defer test.MockVariableValue(&pushBlock, func(context.Context, int64) (bool, error) { return false, nil })()
	hit, err = PrivateAddressCommits(t.Context(), u, code, "")
	require.NoError(t, err)
	assert.Nil(t, hit)
}

func TestRefusalText(t *testing.T) {
	err := &ErrPrivateEmail{Hits: []Hit{{"aaa", "committer"}, {"bbb", "wiki author"}}, More: 3, Placeholder: "u@noreply.example.com"}
	assert.Equal(t, `Import refused by the email-privacy setting "Block pushes that expose my private email address": these commits carry a private email address of your account: aaa (committer), bbb (wiki author) and 3 more. Rewrite the history of the source repository to use u@noreply.example.com, or turn off the setting in your profile settings, then import again.`, err.Error())
}

func TestPrecheck(t *testing.T) { // the clone failure, one per user, and the hit
	u, restore := private(t)
	defer restore()
	ctx := t.Context()
	noCloneLeft := func(after string) {
		entries, err := os.ReadDir(setting.AppDataTempDir("slithub-import-precheck").JoinPath())
		if !os.IsNotExist(err) {
			require.NoError(t, err)
		}
		assert.Empty(t, entries, after)
	}
	assert.NoError(t, Precheck(ctx, u, "http://127.0.0.1:1/x.git"), "an unreachable source skips")
	noCloneLeft("clone failure")
	source := bare(t, t.TempDir())
	sha := commit(t, source, u.Email, other)
	ok, release, err := globallock.TryLock(ctx, "slithub_import_precheck_5")
	require.NoError(t, err)
	require.True(t, ok)
	assert.NoError(t, Precheck(ctx, u, source))
	noCloneLeft("lock held")
	release()
	var refusal *ErrPrivateEmail
	require.ErrorAs(t, Precheck(ctx, u, source), &refusal)
	assert.Equal(t, sha, refusal.Hits[0].SHA)
	noCloneLeft("hit")
}

func TestCheckImported(t *testing.T) {
	u, restore := private(t)
	defer restore()
	ctx := t.Context()
	repo := &repo_model.Repository{ID: 999, OwnerName: "user5", Name: "imported"}
	build := func(codeEmail, wikiEmail string) {
		commit(t, bare(t, gitrepo.RepoLocalPath(repo.CodeStorageRepo())), codeEmail, other)
		if wikiEmail != "" {
			commit(t, bare(t, gitrepo.RepoLocalPath(repo.WikiStorageRepo())), wikiEmail, other)
		}
	}
	exist := func(r gitrepo.RepositoryFacade) bool {
		ok, err := git.IsRepositoryExist(ctx, r)
		require.NoError(t, err)
		return ok
	}

	build(other, "")
	require.NoError(t, CheckImported(ctx, u, repo))
	assert.True(t, exist(repo.CodeStorageRepo()), "control: no hit keeps the directories")

	require.NoError(t, git.DeleteRepository(ctx, repo.CodeStorageRepo()))
	build(other, u.Email)
	var refusal *ErrPrivateEmail
	require.ErrorAs(t, CheckImported(ctx, u, repo), &refusal)
	assert.Equal(t, "wiki author", refusal.Hits[0].Role)
	assert.False(t, exist(repo.CodeStorageRepo()))
	assert.False(t, exist(repo.WikiStorageRepo()))

	require.NoError(t, os.MkdirAll(gitrepo.RepoLocalPath(repo.CodeStorageRepo()), 0o755)) // not a repository: the check errors
	require.Error(t, CheckImported(ctx, u, repo))
	_, err := os.Stat(gitrepo.RepoLocalPath(repo.CodeStorageRepo()))
	assert.True(t, os.IsNotExist(err))
}
