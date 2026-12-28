// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package emailprivacy

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/private"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	account   = "user2@example.com"
	secondary = "second@example.com"
	pusherID  = int64(2)
)

func runGit(t *testing.T, dir string, env []string, args ...string) string {
	cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

// work is a plain repository in which the test makes commits.
type work struct {
	t   *testing.T
	dir string
	n   int
}

func newWork(t *testing.T) *work {
	w := &work{t: t, dir: t.TempDir()}
	runGit(t, w.dir, nil, "init", "-q")
	return w
}

// commit makes a commit without a parent, so that no other commit counts as new with it.
func (w *work) commit(author, committer string, parents ...string) string {
	w.n++
	require.NoError(w.t, os.WriteFile(filepath.Join(w.dir, "f.txt"), []byte(strings.Repeat("x", w.n)), 0o644))
	runGit(w.t, w.dir, nil, "add", "-A")
	tree := runGit(w.t, w.dir, nil, "write-tree")
	args := []string{"commit-tree", tree, "-m", "c"}
	for _, p := range parents {
		args = append(args, "-p", p)
	}
	return runGit(w.t, w.dir, []string{
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=" + author,
		"GIT_COMMITTER_NAME=c", "GIT_COMMITTER_EMAIL=" + committer,
	}, args...)
}

// store puts the object into the bare repository of repo; keep makes a branch point at it (it is then "in the
// repository"), else the object is left unreferenced as in the quarantine of a push.
func (w *work) store(repo *repo_model.Repository, wiki bool, sha string, keep bool) {
	bare := barePath(repo, wiki)
	if _, err := os.Stat(bare); err != nil {
		runGit(w.t, w.dir, nil, "init", "-q", "--bare", bare)
	}
	ref := "refs/tags/tmp" + sha[:8] // a tag ref may point at any object
	runGit(w.t, w.dir, nil, "push", "-q", bare, sha+":"+ref)
	if !keep {
		runGit(w.t, bare, nil, "update-ref", "-d", ref)
	}
}

func barePath(repo *repo_model.Repository, wiki bool) string {
	if wiki {
		return gitrepo.RepoLocalPath(repo.WikiStorageRepo())
	}
	return gitrepo.RepoLocalPath(repo.CodeStorageRepo())
}

func newRepo(t *testing.T, name string, forkOf int64) *repo_model.Repository {
	r := &repo_model.Repository{OwnerID: pusherID, OwnerName: "user2", Name: name, LowerName: name, IsFork: forkOf != 0, ForkID: forkOf}
	require.NoError(t, db.Insert(t.Context(), r))
	return r
}

// prepare hides the email of user 2, adds a secondary address and switches the block on.
func prepare(t *testing.T) {
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).ID(pusherID).Cols("keep_email_private").Update(&user_model.User{KeepEmailPrivate: true})
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &user_model.EmailAddress{UID: pusherID, Email: secondary, LowerEmail: secondary}))
	require.NoError(t, SetPushBlock(ctx, pusherID, true))
}

func noreplyDomain() string { return setting.Service.NoReplyAddress }

func opts(shas ...string) *private.HookOptions {
	return &private.HookOptions{UserID: pusherID, NewCommitIDs: shas}
}

func TestPushBlockSetting(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	on, err := PushBlock(ctx, pusherID) // a missing row is off
	require.NoError(t, err)
	assert.False(t, on)
	require.NoError(t, SetPushBlock(ctx, pusherID, false)) // unchanged: no row written
	v, err := user_model.GetUserSetting(ctx, pusherID, SettingKey, "none")
	require.NoError(t, err)
	assert.Equal(t, "none", v)
	require.NoError(t, SetPushBlock(ctx, pusherID, true))
	on, err = PushBlock(ctx, pusherID)
	require.NoError(t, err)
	assert.True(t, on)
	require.NoError(t, SetPushBlock(ctx, pusherID, false))
	on, err = PushBlock(ctx, pusherID)
	require.NoError(t, err)
	assert.False(t, on)

	// a storage error is returned, not read as "off"
	renameSettings(t, "user_setting", "user_setting_x")
	defer renameSettings(t, "user_setting_x", "user_setting")
	_, err = PushBlock(ctx, pusherID)
	require.Error(t, err)
	assert.Error(t, SetPushBlock(ctx, pusherID, true))
}

func renameSettings(t *testing.T, from, to string) {
	_, err := db.GetEngine(t.Context()).Exec("ALTER TABLE " + from + " RENAME TO " + to)
	require.NoError(t, err)
}

func TestRefusePush(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := newRepo(t, "main-repo", 0)
	w := newWork(t)

	pass := func(name string, o *private.HookOptions) {
		status, msg := refuse(ctx, repo, nil, o)
		assert.Equal(t, 0, status, name+": "+msg)
	}
	refused := func(name string, o *private.HookOptions, role string, sha string) {
		status, msg := refuse(ctx, repo, nil, o)
		assert.Equal(t, http.StatusForbidden, status, name+": "+msg)
		assert.Equal(t, "Push refused: commit "+sha+" carries a private email address of your account as its "+role+
			". Commit with your private commit address 2+user2@"+noreplyDomain()+`, or turn off "Block pushes that expose my private email address" in your profile settings.`, msg, name)
	}

	author := w.commit(account, "c@example.net")
	w.store(repo, false, author, false)
	refused("author", opts(author), "author", author)

	committer := w.commit("other@example.net", account)
	w.store(repo, false, committer, false)
	refused("committer", opts(committer), "committer", committer)

	second := w.commit(secondary, "c@example.net")
	w.store(repo, false, second, false)
	refused("secondary address", opts(second), "author", second)

	mixed := w.commit(strings.ToUpper(account), "c@example.net")
	w.store(repo, false, mixed, false)
	refused("mixed case", opts(mixed), "author", mixed)

	noreply := w.commit("2+user2@"+noreplyDomain(), "2+user2@"+noreplyDomain())
	w.store(repo, false, noreply, false)
	pass("noreply", opts(noreply))

	// a ref deletion, a lightweight tag of a tree
	pass("deletion", opts(strings.Repeat("0", 40)))
	tree := runGit(t, w.dir, nil, "rev-parse", author+"^{tree}")
	w.store(repo, false, tree, false)
	pass("tree", opts(tree))

	// an object that is not there fails closed
	status, _ := refuse(ctx, repo, nil, opts(strings.Repeat("a", 40)))
	assert.Equal(t, http.StatusInternalServerError, status)

	// a commit already reachable from a ref
	kept := w.commit(account, account)
	w.store(repo, false, kept, true)
	pass("already in the repository", opts(kept))

	// a server push for a change request, the Actions bot, a deploy key
	for _, id := range []int64{7, -1} {
		o := opts(author)
		o.PullRequestID = id
		pass("change request", o)
	}
	for _, uid := range []int64{-2, -3, 0} {
		o := opts(author)
		o.UserID = uid
		pass("system user", o)
	}

	// gates: the switch and the hidden email
	require.NoError(t, SetPushBlock(ctx, pusherID, false))
	pass("block off", opts(author))
	require.NoError(t, SetPushBlock(ctx, pusherID, true))
	_, err := db.GetEngine(ctx).ID(pusherID).Cols("keep_email_private").Update(&user_model.User{KeepEmailPrivate: false})
	require.NoError(t, err)
	pass("email not hidden", opts(author))
}

func TestRefusePushWiki(t *testing.T) {
	prepare(t)
	repo := newRepo(t, "wiki-repo", 0)
	w := newWork(t)
	bad := w.commit(account, account)
	w.store(repo, true, bad, false)
	o := opts(bad)
	o.IsWiki = true
	status, msg := refuse(t.Context(), repo, nil, o)
	assert.Equal(t, http.StatusForbidden, status, msg)
	good := w.commit("2+user2@"+noreplyDomain(), "2+user2@"+noreplyDomain())
	w.store(repo, true, good, false)
	o = opts(good)
	o.IsWiki = true
	status, msg = refuse(t.Context(), repo, nil, o)
	assert.Equal(t, 0, status, msg)
}

// TestRefusePushFork: D8 step 3.2, a fork ref whose new tip exists in the base repository is not checked.
func TestRefusePushFork(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	base := newRepo(t, "base-repo", 0)
	fork := newRepo(t, "fork-repo", base.ID)
	orphan := newRepo(t, "orphan-fork", 987654)
	plain := newRepo(t, "plain-repo", 0)
	w := newWork(t)

	published := w.commit(account, account) // in the base repository
	w.store(base, false, published, true)
	w.store(fork, false, published, false)
	w.store(plain, false, published, false)
	w.store(orphan, false, published, false)

	status, msg := refuse(ctx, fork, nil, opts(published))
	assert.Equal(t, 0, status, "fast-forward of Sync fork: "+msg)
	status, _ = refuse(ctx, plain, nil, opts(published))
	assert.Equal(t, http.StatusForbidden, status, "not a fork")
	status, _ = refuse(ctx, orphan, nil, opts(published))
	assert.Equal(t, http.StatusForbidden, status, "the base row is gone")

	fresh := w.commit(account, account) // only in the fork
	w.store(fork, false, fresh, false)
	status, _ = refuse(ctx, fork, nil, opts(fresh))
	assert.Equal(t, http.StatusForbidden, status, "a new commit the base lacks")

	// tip-only rule (A-380 7): a noreply merge tip over a base commit that carries the account address, which the
	// fork lacks, is refused commit by commit
	w2 := newWork(t)
	baseCommit := w2.commit(account, account)
	w2.store(base, false, baseCommit, true)
	hidden := "2+user2@" + noreplyDomain()
	side := w2.commit(hidden, hidden)
	tip := w2.commit(hidden, hidden, side, baseCommit)
	w2.store(fork, false, tip, false)
	status, msg = refuse(ctx, fork, nil, opts(tip))
	assert.Equal(t, http.StatusForbidden, status, "tip is not in the base: "+msg)
	assert.Contains(t, msg, "commit "+baseCommit+" carries")
}

// TestRefusePushSettingError: a failing read of the switch fails closed for a user with a hidden email.
func TestRefusePushSettingError(t *testing.T) {
	prepare(t)
	repo := newRepo(t, "err-repo", 0)
	w := newWork(t)
	sha := w.commit("2+user2@"+noreplyDomain(), "2+user2@"+noreplyDomain())
	w.store(repo, false, sha, false)
	renameSettings(t, "user_setting", "user_setting_x")
	defer renameSettings(t, "user_setting_x", "user_setting")
	status, _ := refuse(t.Context(), repo, nil, opts(sha))
	assert.Equal(t, http.StatusInternalServerError, status)
}

// TestRefusePushOwnNoreply: the user's own noreply address is never private, also when the user added it as an
// email address (mixed case, activated or not); the account address stays refused (012-C16, RD-9).
func TestRefusePushOwnNoreply(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := newRepo(t, "noreply-repo", 0)
	w := newWork(t)
	placeholder := "2+user2@" + noreplyDomain()
	mixedCase := "2+User2@" + strings.ToUpper(noreplyDomain())
	for _, activated := range []bool{false, true} {
		row := &user_model.EmailAddress{UID: pusherID, Email: mixedCase, LowerEmail: strings.ToLower(mixedCase), IsActivated: activated}
		require.NoError(t, db.Insert(ctx, row))
		asAuthor := w.commit(mixedCase, "c@example.net")
		asCommitter := w.commit("other@example.net", mixedCase)
		both := w.commit(placeholder, placeholder)
		for _, sha := range []string{asAuthor, asCommitter, both} {
			w.store(repo, false, sha, false)
			status, msg := refuse(ctx, repo, nil, opts(sha))
			assert.Equal(t, 0, status, "activated=%v: %s", activated, msg)
		}
		bad := w.commit(account, "c@example.net")
		w.store(repo, false, bad, false)
		status, _ := refuse(ctx, repo, nil, opts(bad))
		assert.Equal(t, http.StatusForbidden, status, "the account address stays private, activated=%v", activated)
		_, err := db.GetEngine(ctx).ID(row.ID).Delete(&user_model.EmailAddress{})
		require.NoError(t, err)
	}
}

// TestRefusePushOneWalk: refs that share new history are checked by one `git log` over all new tips (M2).
func TestRefusePushOneWalk(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := newRepo(t, "walk-repo", 0)
	w := newWork(t)
	count := func(o *private.HookOptions) (int, string, int) {
		trace := filepath.Join(t.TempDir(), "trace")
		status, msg := refuse(ctx, repo, []string{"GIT_TRACE=" + trace}, o)
		data, _ := os.ReadFile(trace) // no file: git never ran
		n := 0
		for line := range strings.SplitSeq(string(data), "\n") {
			if strings.Contains(line, "git log ") || strings.Contains(line, "git' 'log'") {
				n++
			}
		}
		return status, msg, n
	}

	bad := w.commit(account, "c@example.net")
	w.store(repo, false, bad, false)
	status, msg, n := count(opts(bad, bad, bad)) // two branches and a tag at one commit
	assert.Equal(t, http.StatusForbidden, status, msg)
	assert.Equal(t, 1, n, "one walk for three refs")

	root := w.commit("2+user2@"+noreplyDomain(), "2+user2@"+noreplyDomain())
	tip := w.commit("2+user2@"+noreplyDomain(), "2+user2@"+noreplyDomain(), root)
	w.store(repo, false, tip, false)
	status, msg, n = count(opts(root, tip, tip))
	assert.Equal(t, 0, status, msg)
	assert.Equal(t, 1, n, "one walk for refs that share history")

	status, _, n = count(opts(strings.Repeat("0", 40))) // only a deletion: no walk
	assert.Equal(t, 0, status)
	assert.Equal(t, 0, n)
}
