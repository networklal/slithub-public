// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setRepo(t *testing.T, doer *user_model.User, repo *repo_model.Repository, key string, v any) {
	t.Helper()
	_, err := slithub_setting.Set(t.Context(), doer, scopeOf(t, repo), key, v)
	require.NoError(t, err)
}

func addWriter(t *testing.T, repoID, userID int64) {
	t.Helper()
	require.NoError(t, db.Insert(t.Context(), &repo_model.Collaboration{RepoID: repoID, UserID: userID, Mode: perm.AccessModeWrite}))
	repo := loadRepo(t, repoID)
	require.NoError(t, repo.LoadOwner(t.Context()))
	require.NoError(t, access_model.RecalculateAccesses(t.Context(), repo))
}

func TestMayBypass(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner, writer, reader := loadUser(t, 2), loadUser(t, 4), loadUser(t, 5)
	repo := loadRepo(t, 1)
	addWriter(t, repo.ID, writer.ID)
	may := func(u *user_model.User, r *repo_model.Repository) bool {
		ok, err := MayBypass(ctx, u, r)
		require.NoError(t, err)
		return ok
	}

	// (i) admins (default)
	assert.True(t, may(owner, repo))
	assert.False(t, may(writer, repo))
	// (ii) writers
	setRepo(t, owner, repo, registry.KeyPushSecretBypass, "writers")
	assert.True(t, may(writer, repo))
	assert.False(t, may(reader, repo))
	// (iii) nobody
	setRepo(t, owner, repo, registry.KeyPushSecretBypass, "nobody")
	assert.False(t, may(owner, repo))
	// (iv) no doer and system doers
	setRepo(t, owner, repo, registry.KeyPushSecretBypass, "writers")
	assert.False(t, may(nil, repo))
	assert.False(t, may(user_model.NewActionsUser(), repo))
	assert.False(t, may(&user_model.User{ID: -1}, repo))
	// (v) a managed fork: permission is read on the source
	src, managed, err := RulesRepo(ctx, &repo_model.Repository{ID: 9001, IsFork: true, ForkID: 2})
	require.NoError(t, err)
	require.True(t, managed)
	assert.False(t, may(writer, src), "a user without admin on the source")
	// (vi) an organisation row does not cascade; under a lock it holds
	org := loadRepo(t, 3)
	siteAdmin := loadUser(t, 1)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: org.OwnerID, Key: registry.KeyPushSecretBypass, Value: "nobody"}})
	assert.True(t, may(siteAdmin, org), "unlocked organisation row, no repository row: default admins")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: org.OwnerID, Key: registry.KeyPushSecretBypass, Value: "nobody", Locked: true}})
	assert.False(t, may(siteAdmin, org), "locked")
}

// bypassRepo is a bare repository with one unreferenced commit adding the given files (name, content).
func bypassRepo(t *testing.T, files ...[2]string) (*git.Repository, string) {
	t.Helper()
	dir := t.TempDir()
	run := func(stdin string, args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Stdin = strings.NewReader(stdin)
		c.Env = append(c.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := c.CombinedOutput()
		require.NoError(t, err, "git %s failed", args[0])
		return strings.TrimSpace(string(out))
	}
	run("", "init", "--bare", "-q", ".")
	var tree strings.Builder
	for _, f := range files {
		tree.WriteString("100644 blob " + run(f[1], "hash-object", "-w", "--stdin") + "\t" + f[0] + "\n")
	}
	head := run("", "commit-tree", run(tree.String(), "mktree"), "-m", "add")
	gitRepo, err := git.OpenRepository(t.Context(), pathRepo(dir))
	require.NoError(t, err)
	t.Cleanup(func() { gitRepo.Close() })
	return gitRepo, head
}

func countEvents(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func TestCheckRefBypass(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner, writer := loadUser(t, 2), loadUser(t, 4)
	repo := loadRepo(t, 1)
	addWriter(t, repo.ID, writer.ID)
	setRepo(t, owner, repo, registry.KeyPushRejectSecrets, true)
	ghToken := "ghp_" + strings.Repeat("a", 36)
	awsKey := "AKIA" + strings.Repeat("Q", 16)
	gitRepo, sha := bypassRepo(t, [2]string{"a.txt", "t=" + ghToken}, [2]string{"b.txt", "k=" + awsKey})
	ref := git.RefNameFromBranch("main")
	zero := strings.Repeat("0", 40)
	check := func(doer *user_model.User, b bypassReq) string {
		msg, err := checkRef(ctx, doer, repo, gitRepo, nil, false, zero, sha, ref, b)
		require.NoError(t, err)
		return msg
	}

	// (i) no reason
	assert.Contains(t, check(owner, bypassReq{}), "secret-bypass-reason")
	// (ii) invalid reason
	assert.Contains(t, check(owner, bypassReq{given: true, reason: "bad\x07"}), "1 to 255 characters")
	assert.Contains(t, check(owner, bypassReq{given: true}), "1 to 255 characters")
	// (iii) a writer with a valid reason
	before := countEvents(t, ActionPushReject)
	msg := check(writer, bypassReq{given: true, reason: "needed"})
	assert.Contains(t, msg, "may not bypass")
	assert.Contains(t, msg, "push.secret_bypass is admins")
	assert.Equal(t, before+1, countEvents(t, ActionPushReject))

	// (iv) the owner: granted, one secret_bypass row, no push_reject row
	before = countEvents(t, ActionPushReject)
	assert.Empty(t, check(owner, bypassReq{given: true, reason: " uniq reason "}))
	assert.Equal(t, before, countEvents(t, ActionPushReject))
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(ActionSecretBypass)).Find(&es))
	require.Len(t, es, 1)
	var md map[string]any
	require.NoError(t, json.Unmarshal([]byte(es[0].Metadata), &md))
	after := md["after"].(map[string]any)
	assert.Equal(t, "uniq reason", after["reason"])
	assert.Equal(t, "a.txt", after["path"])
	assert.Equal(t, "github_token", after["pattern"])
	assert.EqualValues(t, 2, after["findings"])
	assert.Equal(t, sha, after["commit"])
	assert.False(t, strings.Contains(es[0].Metadata, ghToken) || strings.Contains(es[0].Metadata, awsKey), "secret in audit metadata")

	// (vii) fail closed: a record that cannot be written refuses the ref
	old := recordBypass
	recordBypass = func(_ context.Context, _ *user_model.User, _ *repo_model.Repository, _ map[string]any) error {
		return errors.New("db down")
	}
	msg = check(owner, bypassReq{given: true, reason: "again"})
	recordBypass = old
	assert.Contains(t, msg, "could not be recorded")
	assert.EqualValues(t, 1, countEvents(t, ActionSecretBypass))

	// (v) another rule still applies after a bypass
	setRepo(t, owner, repo, registry.KeyPushForbiddenFileNames, `^zz\.txt$`)
	g2, sha2 := bypassRepo(t, [2]string{"a.txt", "t=" + ghToken}, [2]string{"zz.txt", "benign"})
	msg, err := checkRef(ctx, owner, repo, g2, nil, false, zero, sha2, ref, bypassReq{given: true, reason: "r"})
	require.NoError(t, err)
	assert.Contains(t, msg, "push.forbidden_file_names")
	assert.EqualValues(t, 1, countEvents(t, ActionSecretBypass))

	// (vi) the secret file name rule is never bypassed
	setRepo(t, owner, repo, registry.KeyPushForbiddenFileNames, "")
	setRepo(t, owner, repo, registry.KeyPushRejectSecretFiles, true)
	g3, sha3 := bypassRepo(t, [2]string{"a.txt", "t=" + ghToken}, [2]string{"id_rsa", "harmless"})
	msg, err = checkRef(ctx, owner, repo, g3, nil, false, zero, sha3, ref, bypassReq{given: true, reason: "r"})
	require.NoError(t, err)
	assert.Contains(t, msg, "push.reject_secret_files")

	// (viii) a reason that holds a supported secret is refused, not stored and not echoed
	setRepo(t, owner, repo, registry.KeyPushRejectSecretFiles, false)
	bypasses, rejects := countEvents(t, ActionSecretBypass), countEvents(t, ActionPushReject)
	msg = check(owner, bypassReq{given: true, reason: "see " + ghToken})
	assert.True(t, strings.Contains(msg, "must not contain a secret"), "reason refusal text")
	assert.False(t, strings.Contains(msg, ghToken), "secret echoed in the refusal")
	assert.Equal(t, bypasses, countEvents(t, ActionSecretBypass))
	assert.Equal(t, rejects+1, countEvents(t, ActionPushReject))
	var all []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Find(&all))
	for _, e := range all {
		assert.False(t, strings.Contains(e.Metadata, ghToken), "secret in audit metadata")
	}
}

// A secret in a file name is recorded as "(redacted)" in the bypass row (H2).
func TestBypassRedactsSecretPath(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner := loadUser(t, 2)
	repo := loadRepo(t, 1)
	setRepo(t, owner, repo, registry.KeyPushRejectSecrets, true)
	ghToken := "ghp_" + strings.Repeat("b", 36)
	gitRepo, sha := bypassRepo(t, [2]string{ghToken, "t=" + ghToken})
	msg, err := checkRef(ctx, owner, repo, gitRepo, nil, false, strings.Repeat("0", 40), sha, git.RefNameFromBranch("main"), bypassReq{given: true, reason: "r"})
	require.NoError(t, err)
	assert.True(t, msg == "", "bypass refused")
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(ActionSecretBypass)).Find(&es))
	require.Len(t, es, 1)
	assert.True(t, strings.Contains(es[0].Metadata, "(redacted)"), "path not redacted")
	assert.False(t, strings.Contains(es[0].Metadata, ghToken), "secret in audit metadata")
}

// A refusal whose finding path holds a secret shows and stores "(redacted)" (item 1 of the 1024 rulings).
func TestRefusalRedactsSecretPath(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner := loadUser(t, 2)
	repo := loadRepo(t, 1)
	setRepo(t, owner, repo, registry.KeyPushRejectSecrets, true)
	ghToken := "ghp_" + strings.Repeat("d", 36)
	gitRepo, sha := bypassRepo(t, [2]string{ghToken, "t=" + ghToken})
	msg, err := checkRef(ctx, owner, repo, gitRepo, nil, false, strings.Repeat("0", 40), sha, git.RefNameFromBranch("main"), bypassReq{})
	require.NoError(t, err)
	assert.True(t, strings.Contains(msg, "(redacted)"), "path not redacted in the refusal")
	assert.False(t, strings.Contains(msg, ghToken), "secret in the refusal")
	var all []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(ActionPushReject)).Find(&all))
	require.NotEmpty(t, all)
	for _, e := range all {
		assert.False(t, strings.Contains(e.Metadata, ghToken), "secret in push_reject metadata")
	}
}

// When the commits became reachable between the check and the Findings pass, the count is 0: no row, a refusal (H4).
func TestTryBypassFindingsGone(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner := loadUser(t, 2)
	repo := loadRepo(t, 1)
	gitRepo, sha := bypassRepo(t, [2]string{"a.txt", "t=ghp_" + strings.Repeat("c", 36)})
	update := exec.Command("git", "update-ref", "refs/heads/other", sha)
	update.Dir = gitRepo.GitRepoLocation()
	out, err := update.CombinedOutput()
	require.NoError(t, err, string(out))
	c := &compiled{Rules: &Rules{RejectSecrets: true}, gitRepo: gitRepo, scanMax: 1 << 20}
	before := countEvents(t, ActionSecretBypass)
	next, text, granted, err := c.tryBypass(ctx, owner, repo, repo, sha, git.RefNameFromBranch("main"), &refusal{key: registry.KeyPushRejectSecrets}, bypassReq{given: true, reason: "r"})
	require.NoError(t, err)
	assert.Nil(t, next)
	assert.Equal(t, bypassNotRecorded, text)
	assert.False(t, granted)
	assert.Equal(t, before, countEvents(t, ActionSecretBypass))
}
