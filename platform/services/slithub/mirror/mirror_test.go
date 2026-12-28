// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mirror

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_mirror_model "gitea.dev/models/slithub/mirror"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICV0MGX/W9IvLA4FXpIuUcdDcbj5KX4syHgsTy7soVgf"

func TestIsSSH(t *testing.T) {
	for _, a := range []string{"ssh://git@127.0.0.1:22/a/b.git", "ssh://git@[::1]:22/a/b.git", "ssh://git@host.example-1.org/a/b.git"} {
		assert.True(t, IsSSH(a), a)
	}
	for _, a := range []string{
		"ssh://127.0.0.1/a/b.git", "git@host:a/b.git", "ssh://git:pw@host/a/b.git", "ssh://git@h$(id)/a/b.git", "ssh://git@h;id/a/b.git",
		"ssh://git@h&x/a/b.git", "ssh://git@h(x)/a/b.git", "ssh://git@h`id`/a/b.git", "ssh://git@-oProxyCommand=x/a/b.git",
		"ssh://git@host:22;id/a/b.git", "ssh://g$(id)@host/a/b.git", "ssh://-x@host/a/b.git", "http://git@host/a/b.git",
	} {
		assert.False(t, IsSSH(a), a)
	}
}

func encryptForTest(s string) (string, error) { return secret.EncryptSecret(setting.SecretKey, s) }

func row() *slithub_mirror_model.MirrorSSH {
	return &slithub_mirror_model.MirrorSSH{PushMirrorID: 1000, RepoID: 1, Host: "127.0.0.1", Port: "22", PublicKey: testKey, PrivateKey: "x", HostKey: testKey}
}

func TestEnvRefusesUnaccepted(t *testing.T) {
	_, _, err := Env(t.Context(), row())
	assert.ErrorContains(t, err, "host key not accepted")
}

func TestEnvRefusesBadStoredHost(t *testing.T) {
	bad := row()
	bad.AcceptedUnix, bad.Host = 1, "h$(id)"
	env, cleanup, err := Env(t.Context(), bad)
	assert.ErrorContains(t, err, "rule ssh_host")
	assert.Nil(t, env)
	assert.Nil(t, cleanup)
}

func TestEnvQuotes(t *testing.T) {
	for in, want := range map[string]string{"a": `'a'`, "a b": `'a b'`, "a'b": `'a'\''b'`, "$(id)": `'$(id)'`} {
		assert.Equal(t, want, shellQuote(in))
	}
}

// the command line of Env, read back through sh, holds every value unchanged and pins the checked address
func TestEnvPinsAddress(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh and unix file modes")
	}
	require.NoError(t, unittest.PrepareTestDatabase())
	dir := filepath.Join(t.TempDir(), "a 'b")
	require.NoError(t, os.Mkdir(dir, 0o700))
	t.Setenv("TMPDIR", dir)
	defer test.MockVariableValue(&setting.Migrations.AllowedHostList, "loopback")()
	defer registry.Replace(nil)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: "egress.git_enabled", Value: true}})

	r := row()
	r.AcceptedUnix, r.Host = 1, "localhost"
	encrypted, err := encryptForTest("PRIVATE")
	require.NoError(t, err)
	r.PrivateKey = encrypted
	env, cleanup, err := Env(t.Context(), r)
	require.NoError(t, err)

	var cmd []string
	hasPath := false
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "GIT_SSH_COMMAND="); ok {
			cmd = append(cmd, v)
		}
		hasPath = hasPath || strings.HasPrefix(e, "PATH=")
	}
	require.Len(t, cmd, 1)
	assert.True(t, hasPath)
	out, err := exec.CommandContext(context.Background(), "sh", "-c", `printf '%s\n' `+strings.TrimPrefix(cmd[0], "ssh ")).Output()
	require.NoError(t, err)
	args := strings.Split(strings.TrimSpace(string(out)), "\n")
	var keyFile, knownHosts string
	for i, a := range args {
		if a == "-i" {
			keyFile = args[i+1]
		}
		if v, ok := strings.CutPrefix(a, "UserKnownHostsFile="); ok {
			knownHosts = v
		}
	}
	assert.Equal(t, []string{"-F", "/dev/null"}, args[:2])
	assert.Contains(t, args, "StrictHostKeyChecking=yes")
	assert.Contains(t, args, "HostKeyAlias=localhost")
	assert.Condition(t, func() bool {
		for _, a := range args {
			if a == "HostName=127.0.0.1" || a == "HostName=::1" {
				return true
			}
		}
		return false
	}, args)
	assert.True(t, strings.HasPrefix(keyFile, dir))
	info, err := os.Stat(keyFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	assert.FileExists(t, knownHosts)
	cleanup()
	assert.NoFileExists(t, keyFile)
	assert.NoFileExists(t, knownHosts)
}

func acceptFixture(t *testing.T) (*repo_model.Repository, *user_model.User, *slithub_mirror_model.MirrorSSH, func(string) int64) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(slithub_mirror_model.MirrorSSH))
	require.NoError(t, err)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	r := row()
	r.Fingerprint, r.Source = "SHA256:one", slithub_mirror_model.SourceDetected
	require.NoError(t, db.Insert(ctx, r))
	return repo, doer, r, func(action string) int64 {
		n, err := db.GetEngine(ctx).Where("action = ?", action).Count(new(audit_model.Event))
		require.NoError(t, err)
		return n
	}
}

func TestAccept(t *testing.T) {
	repo, doer, r, events := acceptFixture(t)
	ctx := t.Context()

	// a detection that replaces the key before the accept refuses the fingerprint the doer saw
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(testKey))
	require.NoError(t, err)
	shown := *r
	require.NoError(t, replaceHostKey(ctx, repo, r, key, doer))
	assert.ErrorIs(t, Accept(ctx, repo, &shown, "SHA256:one", doer), util.ErrUnprocessableContent)
	assert.ErrorContains(t, Accept(ctx, repo, r, "", doer), "rule match")
	assert.Zero(t, events("mirror_ssh_host_key_accept"))

	require.NoError(t, Accept(ctx, repo, r, ssh.FingerprintSHA256(key), doer))
	got, err := slithub_mirror_model.Get(ctx, 1000)
	require.NoError(t, err)
	assert.NotZero(t, got.AcceptedUnix)
	assert.EqualValues(t, 1, events("mirror_ssh_host_key_accept"))

	require.NoError(t, replaceHostKey(ctx, repo, got, key, doer))
	assert.Zero(t, got.AcceptedUnix)
	assert.EqualValues(t, 1, events("mirror_ssh_host_key_reset"))
}

// a key accepted during the dial is still recorded as reset: the detection reads the row again
func TestReplaceHostKeyReadsCurrentRow(t *testing.T) {
	repo, doer, r, events := acceptFixture(t)
	ctx := t.Context()
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(testKey))
	require.NoError(t, err)
	stale := *r
	require.NoError(t, SetManual(ctx, repo, r, testKey, doer))
	require.NoError(t, replaceHostKey(ctx, repo, &stale, key, doer))
	assert.EqualValues(t, 1, events("mirror_ssh_host_key_reset"))
}

func TestSetManualAudits(t *testing.T) {
	repo, doer, r, events := acceptFixture(t)
	ctx := t.Context()
	assert.ErrorContains(t, SetManual(ctx, repo, r, "not a key", doer), "rule format")
	require.NoError(t, SetManual(ctx, repo, r, testKey, doer))
	got, err := slithub_mirror_model.Get(ctx, 1000)
	require.NoError(t, err)
	assert.Equal(t, slithub_mirror_model.SourceManual, got.Source)
	assert.Equal(t, doer.ID, got.AcceptedBy)
	assert.EqualValues(t, 1, events("mirror_ssh_host_key_accept"))

	// removing the push mirror removes its key material
	pm := &repo_model.PushMirror{RepoID: repo.ID, RemoteName: "m"}
	require.NoError(t, db.Insert(ctx, pm))
	k := row()
	k.PushMirrorID = pm.ID
	require.NoError(t, db.Insert(ctx, k))
	require.NoError(t, repo_model.DeletePushMirrors(ctx, repo_model.PushMirrorOptions{ID: pm.ID, RepoID: repo.ID}))
	unittest.AssertNotExistsBean(t, &slithub_mirror_model.MirrorSSH{PushMirrorID: pm.ID})
}

func TestSyncAllowed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	defer registry.Replace(nil)
	defer test.MockVariableValue(&setting.Mirror.Enabled, false)()
	pm := &repo_model.PushMirror{RepoID: 1, RemoteName: "m"}
	require.NoError(t, db.Insert(ctx, pm))
	assert.False(t, SyncAllowed(ctx, false, 1))
	assert.False(t, SyncAllowed(ctx, true, pm.ID))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyMirrorRepoEnabled, Value: true}})
	assert.True(t, SyncAllowed(ctx, false, 1))
	assert.True(t, SyncAllowed(ctx, true, pm.ID))
	assert.False(t, SyncAllowed(ctx, false, 2))
	setting.Mirror.Enabled = true
	assert.True(t, SyncAllowed(ctx, false, 2))
}
