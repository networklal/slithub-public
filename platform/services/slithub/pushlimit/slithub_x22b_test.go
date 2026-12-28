// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushlimit

import (
	"os"
	"path/filepath"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/private"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LR-94: the size walk lists object IDs without their paths.
func TestSlithubX22bSizeWalkWithoutNames(t *testing.T) {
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

	Respond(ctx, append(os.Environ(), "GIT_TRACE="+trace), &private.HookOptions{NewCommitIDs: []string{head}})
	out, err := os.ReadFile(trace)
	require.NoError(t, err)
	assert.Contains(t, string(out), "--no-object-names")
}
