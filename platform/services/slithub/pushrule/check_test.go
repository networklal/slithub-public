// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/modules/git"
	"gitea.dev/modules/json"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestChangedFiles(t *testing.T) {
	z := "\x00"
	out := ":000000 100644 " + strings.Repeat("0", 40) + " aaaa A" + z + "new file.txt" + z +
		":100644 100644 bbbb cccc M" + z + "dir/mod.go" + z +
		":100644 000000 dddd " + strings.Repeat("0", 40) + " D" + z + "gone.txt" + z +
		":000000 160000 0000 eeee A" + z + "sub" + z
	paths, blobs, status := changedFiles(out)
	assert.Equal(t, []string{"new file.txt", "dir/mod.go"}, paths)
	assert.Equal(t, []string{"aaaa", "cccc"}, blobs)
	assert.Equal(t, []string{"A", "M"}, status)
	paths, _, _ = changedFiles("")
	assert.Empty(t, paths)
}

func TestFindSecret(t *testing.T) {
	// secret-scan:fixture (a key header only, no key)
	assert.Equal(t, "private_key", findSecret([]byte("x\n-----BEGIN OPENSSH PRIVATE KEY-----\n")))
	assert.Equal(t, "aws_access_key_id", findSecret([]byte("key=AKIA"+strings.Repeat("A", 16))))
	assert.Equal(t, "github_token", findSecret([]byte("ghp_"+strings.Repeat("a", 36))))
	assert.Equal(t, "gitlab_token", findSecret([]byte("glpat-"+strings.Repeat("b", 20))))
	assert.Empty(t, findSecret([]byte("nothing here")))
}

// TestCheckRefBranchName needs no git process: the branch name rule refuses before any git command runs.
func TestCheckRefBranchName(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner, repo := loadUser(t, 2), loadRepo(t, 1)
	_, err := slithub_setting.Set(ctx, owner, scopeOf(t, repo), registry.KeyPushBranchNamePattern, "^(main|feature/.+)$")
	require.NoError(t, err)
	sha := strings.Repeat("1", 40)

	msg, err := CheckRef(ctx, owner, repo, nil, nil, false, strings.Repeat("0", 40), sha, git.RefNameFromBranch("bad"))
	require.NoError(t, err)
	assert.Equal(t, "Push refused by push rule push.branch_name_pattern of user2/repo1: branch name does not match ^(main|feature/.+)$ (ref refs/heads/bad, commit "+sha+")", msg)

	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(ActionPushReject)).Find(&es))
	require.Len(t, es, 1)
	var md map[string]any
	require.NoError(t, json.Unmarshal([]byte(es[0].Metadata), &md))
	after := md["after"].(map[string]any)
	assert.Equal(t, registry.KeyPushBranchNamePattern, after["rule"])
	assert.Equal(t, "user2/repo1", after["rules_from"])

	// the wiki flag and a deletion give no message
	msg, err = CheckRef(ctx, owner, repo, nil, nil, true, "", sha, git.RefNameFromBranch("bad"))
	require.NoError(t, err)
	assert.Empty(t, msg)
	msg, err = CheckRef(ctx, owner, repo, nil, nil, false, sha, strings.Repeat("0", 40), git.RefNameFromBranch("bad"))
	require.NoError(t, err)
	assert.Empty(t, msg)
}

func TestSecretFileKind(t *testing.T) { // slithub: BR-REPO-06-005
	for p, want := range map[string]string{
		".aws/credentials":      "cloud credentials",
		"home/.AWS/Credentials": "cloud credentials",
		".config/gcloud/application_default_credentials.json": "cloud credentials",
		"gcloud/credentials.db":                               "cloud credentials",
		".azure/accessTokens.json":                            "cloud credentials",
		"keys/id_ed25519":                                     "SSH private key",
		"id_dsa":                                              "SSH private key",
		"x/id_ecdsa":                                          "SSH private key",
		"id_ecdsa_sk":                                         "SSH private key",
		"id_ed25519_sk":                                       "SSH private key",
		".azure/msal_token_cache.json":                        "cloud credentials",
		"aws/credentials":                                     "cloud credentials",
		".sh_history":                                         "shell history",
		".ksh_history":                                        "shell history",
		".history":                                            "shell history",
		"home/fish_history":                                   "shell history",
		"id_RSA":                                              "SSH private key",
		"certs/site.pem":                                      "PEM file",
		"tls/server.key":                                      "key file",
		".bash_history":                                       "shell history",
		"home/.zsh_history":                                   "shell history",
		"keys/id_ed25519.pub":                                 "",
		"notes.txt":                                           "",
		"application_default_credentials.json":                "",
		"dir.aws/credentials":                                 "",
		"key":                                                 "",
	} {
		assert.Equal(t, want, SecretFileKind(p), p)
	}
}

func TestChangedFilesStatus(t *testing.T) { // slithub: BR-REPO-06-005
	z := "\x00"
	out := ":000000 100644 0000 aaaa A" + z + "a" + z + ":100644 100644 bbbb cccc M" + z + "m" + z +
		":100644 120000 bbbb dddd T" + z + "t" + z + ":100644 000000 eeee 0000 D" + z + "d" + z +
		":000000 160000 0000 ffff A" + z + "sub" + z
	_, _, status := changedFiles(out)
	assert.Equal(t, []string{"A", "M", "T"}, status)
}

// TestSecretFileCheck: an added secret file is refused by name, a modified one is not (D4).
func TestSecretFileCheck(t *testing.T) { // slithub: BR-REPO-06-005
	dir := t.TempDir()
	run := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	commit := func(file, content string) string {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, filepath.Dir(file)), 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644))
		run("add", "-A")
		run("commit", "-m", "c")
		return run("rev-parse", "HEAD")
	}
	run("init", "-q")
	added := commit("keys/id_rsa", "x")
	modified := commit("keys/id_rsa", "y")
	plain := commit("notes.txt", "n")
	gitRepo, err := git.OpenRepositoryLocal(t.Context(), dir)
	require.NoError(t, err)
	defer gitRepo.Close()

	on := &compiled{Rules: &Rules{RejectSecretFiles: true}, gitRepo: gitRepo}
	r, err := on.checkFiles(t.Context(), added)
	require.NoError(t, err)
	require.NotNil(t, r)
	assert.Equal(t, registry.KeyPushRejectSecretFiles, r.key)
	assert.Equal(t, "keys/id_rsa", r.path)
	assert.Contains(t, r.reason, "SSH private key")
	for _, sha := range []string{modified, plain} {
		r, err = on.checkFiles(t.Context(), sha)
		require.NoError(t, err)
		assert.Nil(t, r, sha)
	}
	off := &compiled{Rules: &Rules{}, gitRepo: gitRepo}
	r, err = off.checkFiles(t.Context(), added)
	require.NoError(t, err)
	assert.Nil(t, r)
}
