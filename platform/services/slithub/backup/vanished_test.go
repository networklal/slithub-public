// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package backup

import (
	"os"
	"path/filepath"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// X21b finding 24: a repository directory gone after the listing does not fail the run.
func TestBundleSkipsVanishedRepository(t *testing.T) {
	prepare(t)
	w := &writer{ctx: t.Context()}
	assert.NoError(t, w.bundle("repositories", "u", "gone.git"))
}

// X21b finding 26: a repository pending deletion keeps its default branch through a restore.
func TestRestoreReposPendingRepository(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).ID(1).Cols("default_branch").NoAutoTime().Update(&repo_model.Repository{DefaultBranch: "develop"})
	require.NoError(t, err)
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DueUnix: 1}))
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "repos", "user2"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "repos", "user2", "repo1.git.empty"), nil, 0o600))

	require.NoError(t, restoreRepos(ctx, dir))
	head, err := os.ReadFile(filepath.Join(setting.RepoRootPath, "user2", "repo1.git", "HEAD"))
	require.NoError(t, err)
	assert.Equal(t, "ref: refs/heads/develop\n", string(head))
}
