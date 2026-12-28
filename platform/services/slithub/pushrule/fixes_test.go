// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"testing"

	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func hasRepoRow(t *testing.T, repoID int64, key string) bool {
	_, has, err := slithub_setting_model.Get(t.Context(), registry.ScopeRepo, repoID, key)
	require.NoError(t, err)
	return has
}

// TestCopyDefaultsNearestGroup (X-12): org17 is made a subgroup of org3; its repository copies org3's rows,
// not the instance rows, because org17 has none of its own.
func TestCopyDefaultsNearestGroup(t *testing.T) {
	prepare(t)
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	ctx := t.Context()
	admin := loadUser(t, 1)
	require.NoError(t, slithub_setting.SetMany(ctx, admin, slithub_setting.ScopeInstance(), map[string]any{registry.KeyPushBranchNamePattern: "^inst$"}))
	require.NoError(t, slithub_setting.SetMany(ctx, admin, slithub_setting.ScopeOfOrg(loadUser(t, 3)), map[string]any{registry.KeyPushCommitMessagePattern: "^G-"}))

	repo := loadRepo(t, 23) // org17/big_test_public_4
	require.NoError(t, CopyDefaults(ctx, admin, repo))
	assert.Equal(t, int64(1), repoRows(t, repo.ID))
	assert.True(t, hasRepoRow(t, repo.ID, registry.KeyPushCommitMessagePattern))
	assert.False(t, hasRepoRow(t, repo.ID, registry.KeyPushBranchNamePattern))
}

// TestCopyDefaultsIgnoresUpperLock (X-12): a lock above the source never changes what is copied.
func TestCopyDefaultsIgnoresUpperLock(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin := loadUser(t, 1)
	inst := slithub_setting.ScopeInstance()
	require.NoError(t, slithub_setting.SetMany(ctx, admin, inst, map[string]any{registry.KeyPushBranchNamePattern: "^inst$"}))
	_, err := slithub_setting.Lock(ctx, admin, inst, registry.KeyPushBranchNamePattern)
	require.NoError(t, err)
	require.NoError(t, slithub_setting.SetMany(ctx, admin, slithub_setting.ScopeOfOrg(loadUser(t, 3)), map[string]any{registry.KeyPushCommitMessagePattern: "^T-"}))

	repo := loadRepo(t, 3)
	require.NoError(t, CopyDefaults(ctx, admin, repo))
	assert.Equal(t, int64(1), repoRows(t, repo.ID))
	assert.True(t, hasRepoRow(t, repo.ID, registry.KeyPushCommitMessagePattern))
	assert.False(t, hasRepoRow(t, repo.ID, registry.KeyPushBranchNamePattern))
}

// TestDeleteSkipsLocked (X-12): Delete removes the unlocked repo row and keeps the row under an org lock.
func TestDeleteSkipsLocked(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, owner := loadUser(t, 1), loadUser(t, 2)
	repo := loadRepo(t, 3)
	s := scopeOf(t, repo)
	require.NoError(t, slithub_setting.SetMany(ctx, admin, s, map[string]any{
		registry.KeyPushBranchNamePattern:    "^a$",
		registry.KeyPushCommitMessagePattern: "^b",
	}))
	_, err := slithub_setting.Lock(ctx, admin, slithub_setting.ScopeOfOrg(loadUser(t, 3)), registry.KeyPushCommitMessagePattern)
	require.NoError(t, err)

	require.NoError(t, Delete(ctx, owner, repo))
	assert.False(t, hasRepoRow(t, repo.ID, registry.KeyPushBranchNamePattern))
	assert.True(t, hasRepoRow(t, repo.ID, registry.KeyPushCommitMessagePattern))
}
