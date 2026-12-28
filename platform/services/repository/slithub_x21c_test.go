// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository // slithub: BR-REPO-06-001

import (
	"testing"

	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	slithub_refname "gitea.dev/services/slithub/refname"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlithubRenameBranchNameRule (A-423 finding 34): a rename obeys push.branch_name_pattern.
func TestSlithubRenameBranchNameRule(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	scope, err := slithub_setting.ScopeOfRepo(t.Context(), repo)
	require.NoError(t, err)
	_, err = slithub_setting.Set(t.Context(), owner, scope, registry.KeyPushBranchNamePattern, "^(master|feature/.+)$")
	require.NoError(t, err)
	t.Cleanup(func() { registry.Replace(nil) }) // A-88

	_, err = RenameBranch(t.Context(), repo, owner, "branch2", "whatever")
	require.True(t, slithub_refname.IsErrNameRule(err), "%v", err)
	assert.Contains(t, err.Error(), registry.KeyPushBranchNamePattern)
	unittest.AssertExistsAndLoadBean(t, &git_model.Branch{RepoID: repo.ID, Name: "branch2"})
}
