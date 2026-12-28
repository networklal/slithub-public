// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushlimit

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/private"
	"gitea.dev/modules/slithub/registry"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// X21b finding 40: several pushed refs cost one walk of the history.
func TestRespondWalksOnce(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	gitRepo, err := git.OpenRepository(t.Context(), repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	head, err := gitRepo.GetBranchCommitID(t.Context(), "master")
	require.NoError(t, err)
	ctx, _ := contexttest.MockPrivateContext(t, "/")
	ctx.Repo = &gitea_context.Repository{Repository: repo, GitRepo: gitRepo}
	trace := filepath.Join(t.TempDir(), "trace")

	Respond(ctx, append(os.Environ(), "GIT_TRACE="+trace), &private.HookOptions{NewCommitIDs: []string{head, head, head}})
	out, err := os.ReadFile(trace)
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(string(out), "built-in: git rev-list"))
}

// X21b finding 40: a blob at the limit is refused also when it is itself a tip or the target of a pushed tag.
func TestRespondRefusesBlobNamedAsTip(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyPushFileBlockMB, Value: int64(1)}})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	gitRepo, err := git.OpenRepository(t.Context(), repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	env := append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	// objects only, no ref: what a branch names is left out by --not --branches (a blob only reached through history is not)
	write := func(stdin string, cmd *gitcmd.Command) string {
		out, _, runErr := cmd.WithRepo(repo).WithEnv(env).WithStdinBytes([]byte(stdin)).RunStdString(t.Context())
		require.NoError(t, runErr)
		return strings.TrimSpace(out)
	}
	blob := write(strings.Repeat("x", mebibyte), gitcmd.NewCommand("hash-object", "-w", "--stdin"))
	tree := write("100644 blob "+blob+"\tbig\n", gitcmd.NewCommand("mktree"))
	commit := write("big\n", gitcmd.NewCommand("commit-tree").AddDynamicArguments(tree))
	tag := write("object "+blob+"\ntype blob\ntag big\ntagger t <t@example.com> 0 +0000\n\nbig\n", gitcmd.NewCommand("mktag"))

	for name, tips := range map[string][]string{"tag after": {commit, tag}, "tag before": {tag, commit}, "bare blob": {commit, blob}} {
		ctx, resp := contexttest.MockPrivateContext(t, "/")
		ctx.Repo = &gitea_context.Repository{Repository: repo, GitRepo: gitRepo}
		assert.True(t, Respond(ctx, env, &private.HookOptions{NewCommitIDs: tips}), name)
		assert.Equal(t, http.StatusForbidden, resp.Code, name)
	}
}
