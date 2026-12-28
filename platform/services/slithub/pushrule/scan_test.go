// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"os/exec"
	"strings"
	"testing"

	"gitea.dev/modules/git"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFindingsPatternPathCommit(t *testing.T) {
	gitRepo, head, secret := secretRepo(t)
	f, err := Findings(t.Context(), gitRepo, nil, head, 10)
	require.NoError(t, err)
	require.Len(t, f, 1)
	assert.Equal(t, Finding{Commit: head, Path: "keys/aws.txt", Pattern: "aws_access_key_id"}, f[0])
	assert.NotContains(t, f[0].Commit+f[0].Path+f[0].Pattern, secret) // no matched bytes
	none, err := Findings(t.Context(), gitRepo, nil, head, 0)
	require.NoError(t, err)
	assert.Empty(t, none)
}

func TestFindingsSkipsOverScanMax(t *testing.T) {
	gitRepo, head, _ := secretRepo(t)
	setInstance(t, registry.KeyPushSecretScanMaxBytes, int64(8))
	f, err := Findings(t.Context(), gitRepo, nil, head, 10)
	require.NoError(t, err)
	assert.Empty(t, f)
}

// secretRepo is a bare repository holding one commit that no ref points at (as in the pre-receive quarantine); the
// commit adds keys/aws.txt with an AWS key shape built at run time.
func secretRepo(t *testing.T) (*git.Repository, string, string) {
	t.Helper()
	dir := t.TempDir()
	run := func(stdin string, args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Stdin = strings.NewReader(stdin)
		c.Env = append(c.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := c.CombinedOutput()
		require.NoError(t, err, string(out))
		return strings.TrimSpace(string(out))
	}
	run("", "init", "--bare", "-q", ".")
	secret := "AKIA" + strings.Repeat("Q", 16)
	blob := run("token="+secret+"\n", "hash-object", "-w", "--stdin")
	sub := run("100644 blob "+blob+"\taws.txt\n", "mktree")
	root := run("040000 tree "+sub+"\tkeys\n", "mktree")
	head := run("", "commit-tree", root, "-m", "add")
	gitRepo, err := git.OpenRepository(t.Context(), pathRepo(dir))
	require.NoError(t, err)
	t.Cleanup(func() { gitRepo.Close() })
	return gitRepo, head, secret
}

func setInstance(t *testing.T, key string, v any) {
	t.Helper()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: key, Value: v}})
	t.Cleanup(func() { registry.Replace(nil) })
}

// pathRepo opens a repository by absolute path.
type pathRepo string

func (p pathRepo) GitRepoManagedID() string { return "test:" + string(p) }
func (p pathRepo) GitRepoLocation() string  { return string(p) }
func (p pathRepo) LogString() string        { return string(p) }
