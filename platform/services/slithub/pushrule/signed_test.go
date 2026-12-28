// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func verified(signer *user_model.User) *asymkey_model.CommitVerification {
	return &asymkey_model.CommitVerification{Verified: true, SigningUser: signer}
}

// authors replaces the author lookup: the e-mail "a<id>" belongs to account id.
func authors(t *testing.T, id int64, err error) {
	t.Cleanup(test.MockVariableValue(&userByEmail, func(context.Context, string) (*user_model.User, error) {
		if err != nil {
			return nil, err
		}
		return &user_model.User{ID: id}, nil
	}))
}

func TestSignatureRefusal(t *testing.T) { // slithub: BR-REPO-06-009
	commit := &git.Commit{Author: &git.Signature{Email: "author@example.com"}}
	signer := &user_model.User{ID: 2}
	noAccount := user_model.ErrUserNotExist{}
	for name, c := range map[string]struct {
		v       *asymkey_model.CommitVerification
		author  int64
		lookup  error
		partial bool
		want    string
	}{
		"unverified":                 {&asymkey_model.CommitVerification{}, 2, nil, false, registry.KeyPushRequireSignedCommits},
		"author is the signer":       {verified(signer), 2, nil, true, ""},
		"other author, switch off":   {verified(signer), 4, nil, false, ""},
		"other author, switch on":    {verified(signer), 4, nil, true, registry.KeyPushRejectPartialSignatures},
		"author without account":     {verified(signer), 0, noAccount, true, ""},
		"instance key":               {verified(&user_model.User{}), 4, nil, true, ""},
		"removed signer":             {verified(&user_model.User{ID: -1}), 4, nil, true, registry.KeyPushRejectPartialSignatures},
		"no signer":                  {verified(nil), 4, nil, true, registry.KeyPushRejectPartialSignatures},
		"removed signer, no account": {verified(&user_model.User{ID: -1}), 0, noAccount, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(test.MockVariableValue(&verifyCommit, func(context.Context, *git.Commit) *asymkey_model.CommitVerification { return c.v }))
			authors(t, c.author, c.lookup)
			key, _, err := signatureRefusal(t.Context(), commit, c.partial)
			require.NoError(t, err)
			assert.Equal(t, c.want, key)
		})
	}

	t.Cleanup(test.MockVariableValue(&verifyCommit, func(context.Context, *git.Commit) *asymkey_model.CommitVerification { return verified(signer) }))
	authors(t, 0, errors.New("db-internal-detail"))
	_, _, err := signatureRefusal(t.Context(), commit, true)
	assert.ErrorIs(t, err, errAuthorLookup)
	assert.NotContains(t, err.Error(), "db-internal-detail")
}

// signedRepo is a repository with the commit M0 on main and X, Y on top of it.
func signedRepo(t *testing.T) (dir, m0, x, y string) {
	dir = t.TempDir()
	run := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	commit := func(name string) string {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644))
		run("add", "-A")
		run("commit", "-q", "-m", name)
		return run("rev-parse", "HEAD")
	}
	run("init", "-q", "-b", "main")
	m0 = commit("base.txt")
	run("checkout", "-q", "-b", "feat")
	x, y = commit("x.txt"), commit("y.txt")
	run("checkout", "-q", "main")
	run("branch", "-q", "-D", "feat")
	return dir, m0, x, y
}

func switchOn(t *testing.T, key string) {
	_, err := slithub_setting.Set(t.Context(), loadUser(t, 2), scopeOf(t, loadRepo(t, 1)), key, true)
	require.NoError(t, err)
}

func TestLoadRejectPartial(t *testing.T) { // slithub: BR-REPO-06-009
	prepare(t)
	rules, _, _, err := Load(t.Context(), loadRepo(t, 1))
	require.NoError(t, err)
	assert.False(t, rules.RejectPartialSignatures)
	switchOn(t, registry.KeyPushRejectPartialSignatures)
	rules, _, _, err = Load(t.Context(), loadRepo(t, 1))
	require.NoError(t, err)
	assert.True(t, rules.RejectPartialSignatures)
}

func TestPartialCommit(t *testing.T) { // slithub: BR-REPO-06-009
	prepare(t)
	dir, m0, x, y := signedRepo(t)
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), dir)
	require.NoError(t, err)
	defer gitRepo.Close()
	calls := 0
	// X is fully verified, Y is partial
	t.Cleanup(test.MockVariableValue(&verifyCommit, func(_ context.Context, c *git.Commit) *asymkey_model.CommitVerification {
		calls++
		if c.ID.String() == y {
			return verified(&user_model.User{ID: 2})
		}
		return verified(&user_model.User{ID: 4})
	}))
	authors(t, 4, nil)
	partial := func(old, newID string) string {
		sha, err := PartialCommit(t.Context(), loadRepo(t, 1), gitRepo, nil, old, newID)
		require.NoError(t, err)
		return sha
	}

	assert.Empty(t, partial(m0, y))
	assert.Zero(t, calls, "switch off: no commit is read")
	switchOn(t, registry.KeyPushRejectPartialSignatures)
	assert.Equal(t, y, partial(m0, y))
	assert.Equal(t, y, partial(strings.Repeat("0", 40), y), "branch creation")
	assert.Empty(t, partial(m0, x))
}

func TestRefuseMergePartial(t *testing.T) { // slithub: BR-REPO-06-009
	prepare(t)
	dir, m0, x, _ := signedRepo(t)
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), dir)
	require.NoError(t, err)
	defer gitRepo.Close()
	switchOn(t, registry.KeyPushRequireSignedCommits)
	t.Cleanup(test.MockVariableValue(&verifyCommit, func(context.Context, *git.Commit) *asymkey_model.CommitVerification {
		return verified(&user_model.User{ID: 2})
	}))
	authors(t, 4, nil)
	rejects := func() (es []*audit_model.Event) {
		require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(ActionPushReject)).Find(&es))
		return es
	}
	refuse := func() (bool, int, string) {
		ctx, resp := contexttest.MockPrivateContext(t, "/")
		ctx.Doer = loadUser(t, 2)
		ctx.Repo = &gitea_context.Repository{Repository: loadRepo(t, 1), GitRepo: gitRepo}
		wrote := RefuseMerge(ctx, nil, m0, x, git.RefNameFromBranch("main"), true)
		return wrote, resp.Code, resp.Body.String()
	}

	wrote, _, _ := refuse()
	assert.False(t, wrote, "switch off")
	assert.Empty(t, rejects())

	switchOn(t, registry.KeyPushRejectPartialSignatures)
	wrote, status, body := refuse()
	assert.True(t, wrote)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, body, registry.KeyPushRejectPartialSignatures)
	assert.Contains(t, body, "partially verified")
	assert.Contains(t, body, x)
	es := rejects()
	require.Len(t, es, 1)
	var md map[string]any
	require.NoError(t, json.Unmarshal([]byte(es[0].Metadata), &md))
	assert.Equal(t, registry.KeyPushRejectPartialSignatures, md["after"].(map[string]any)["rule"])
}
