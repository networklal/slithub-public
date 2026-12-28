// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	repo_module "gitea.dev/modules/repository"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// an empty repository whose HEAD is not the ini value: a first push of the ini-named branch moves HEAD (BR-REPO-03-011)
func TestPushNewBranchSetsHead(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, repo.LoadOwner(ctx))
	pusher := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	defer test.MockVariableValue(&setting.Repository.DefaultBranch, "master")()
	require.NoError(t, git.SetDefaultBranch(ctx, repo, "develop"))
	repo.DefaultBranch, repo.IsEmpty = "develop", true

	gitRepo, err := git.OpenRepository(ctx, repo.CodeStorageRepo())
	require.NoError(t, err)
	defer gitRepo.Close()
	commit, err := gitRepo.GetBranchCommit(ctx, "master")
	require.NoError(t, err)
	_, err = pushNewBranch(ctx, repo, gitRepo, pusher, &repo_module.PushUpdateOptions{
		RefFullName: git.RefNameFromBranch("master"), NewCommitID: commit.ID.String(),
	}, commit)
	require.NoError(t, err)
	head, err := git.GetDefaultBranch(ctx, repo)
	require.NoError(t, err)
	assert.Equal(t, "master", head)
	assert.Equal(t, "master", repo.DefaultBranch)
}
