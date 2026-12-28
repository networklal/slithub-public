// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package deploytoken

import (
	"testing"
	"time"

	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	secret_module "gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// org3 is the root, org17 its subgroup, org19 a subgroup of org17 (repository 27 belongs to org19).
func tree(t *testing.T) {
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "org17", Depth: 2}, {OrgID: 19, ParentID: 17, Segment: "org19", Depth: 3}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
}

func TestGroupTokenReachesChildRepos(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	tree(t)
	ctx := t.Context()
	key, err := NewGroupToken(ctx, 3, "g", perm.AccessModeRead, &Side{Scopes: ScopeReadRepository})
	require.NoError(t, err)
	assert.Zero(t, key.RepoID)
	for _, owner := range []int64{3, 17, 19} {
		k, err := GroupKeyFor(ctx, owner, key.ID)
		require.NoError(t, err)
		assert.NotNil(t, k, "owner %d is the group or a child group", owner)
	}
	k, err := GroupKeyFor(ctx, 2, key.ID) // user2 is outside the group
	require.NoError(t, err)
	assert.Nil(t, k)

	// the name is unique per organisation, not across organisations
	_, err = NewGroupToken(ctx, 3, "g", perm.AccessModeRead, &Side{Scopes: ScopeReadRepository})
	var re *RuleError
	require.ErrorAs(t, err, &re)
	_, err = NewGroupToken(ctx, 17, "g", perm.AccessModeRead, &Side{Scopes: ScopeReadRepository})
	require.NoError(t, err)

	// a deleted organisation takes its group tokens with it
	require.NoError(t, DeleteOwnerRows(ctx, 3))
	s, err := GetByKey(ctx, key.ID)
	require.NoError(t, err)
	assert.Nil(t, s)
	unittest.AssertNotExistsBean(t, &deploykey_model.DeployKey{ID: key.ID})
}

func addProjectToken(t *testing.T, name string, side *Side) *deploykey_model.DeployKey {
	key, err := deploykey_model.AddDeployKeyToken(t.Context(), 1, name, perm.AccessModeRead)
	require.NoError(t, err)
	if side != nil {
		side.KeyID = key.ID
		require.NoError(t, side.Seal(name, key.Token))
		require.NoError(t, Insert(t.Context(), side))
	}
	return key
}

func TestExpiredRefused(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, now := t.Context(), time.Now()
	past := addProjectToken(t, "past", &Side{ExpiresUnix: now.Unix() - 1})
	future := addProjectToken(t, "future", &Side{ExpiresUnix: now.Add(time.Hour).Unix()})
	plain := addProjectToken(t, "plain", nil)
	assert.ErrorIs(t, CheckUse(ctx, past.ID, "deploy-token", false, now), ErrRefused)
	assert.NoError(t, CheckUse(ctx, future.ID, "deploy-token", false, now))
	assert.NoError(t, CheckUse(ctx, plain.ID, "anyone", false, now), "an upstream token without side row passes")
}

func TestUsernameMustMatch(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, now := t.Context(), time.Now()
	key := addProjectToken(t, "cu", &Side{Username: "ci-user"})
	assert.NoError(t, CheckUse(ctx, key.ID, "ci-user", false, now))
	assert.ErrorIs(t, CheckUse(ctx, key.ID, "CI-user", false, now), ErrRefused, "case-sensitive")
	assert.ErrorIs(t, CheckUse(ctx, key.ID, "deploy-token", false, now), ErrRefused)
	assert.ErrorIs(t, CheckUse(ctx, key.ID, key.Token, true, now), ErrRefused, "the token as username")
	free := addProjectToken(t, "any", &Side{})
	assert.NoError(t, CheckUse(ctx, free.ID, "whoever", false, now))
}

func TestReservedNameSecretEncrypted(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.SecretKey, "s43-test-key")()
	tree(t)
	ctx := t.Context()
	other := addProjectToken(t, "other", &Side{Username: "x"})
	s, err := GetByKey(ctx, other.ID)
	require.NoError(t, err)
	assert.Empty(t, s.SecretEnc, "only the reserved name stores the value")

	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	_, _, ok, err := Reserved(ctx, repo1)
	require.NoError(t, err)
	assert.False(t, ok)

	key := addProjectToken(t, ReservedName, &Side{Username: "ci-deployer"})
	s, err = GetByKey(ctx, key.ID)
	require.NoError(t, err)
	assert.NotEmpty(t, s.SecretEnc)
	assert.NotContains(t, s.SecretEnc, key.Token)
	plain, err := secret_module.DecryptSecret(setting.SecretKey, s.SecretEnc)
	require.NoError(t, err)
	assert.Equal(t, key.Token, plain)
	user, pw, ok, err := Reserved(ctx, repo1)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "ci-deployer", user)
	assert.Equal(t, key.Token, pw)

	// a group token reaches repository 27 of org19 through its ancestor org3; expired ones are skipped
	repo27 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 27})
	_, err = NewGroupToken(ctx, 17, ReservedName, perm.AccessModeRead, &Side{Username: "old", ExpiresUnix: time.Now().Unix() - 1})
	require.NoError(t, err)
	g, err := NewGroupToken(ctx, 3, ReservedName, perm.AccessModeRead, &Side{})
	require.NoError(t, err)
	user, _, ok, err = Reserved(ctx, repo27)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, (&Side{}).ShownUsername(g.ID), user)
}

func TestScopesToMode(t *testing.T) {
	m, s, err := ParseScopes([]string{ScopeReadRepository})
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeRead, m)
	assert.Equal(t, "read_repository", s)
	m, s, err = ParseScopes([]string{ScopeReadRepository, ScopeWriteRepository, ScopeReadRepository})
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeWrite, m)
	assert.Equal(t, "read_repository,write_repository", s)
	m, _, err = ParseScopes([]string{ScopeWriteRepository})
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeWrite, m)
	m, _, err = ParseScopes([]string{"read_package_registry"})
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeNone, m, "a registry-only list cannot clone (contract S43b)")
	for in, rule := range map[string]string{"bogus": "scope_known"} {
		_, _, err = ParseScopes([]string{in})
		require.Error(t, err)
		assert.Contains(t, err.Error(), rule)
	}
	_, _, err = ParseScopes(nil)
	assert.ErrorContains(t, err, "scope_required")
	assert.Equal(t, "read_repository,write_repository", ScopesOfMode(perm.AccessModeWrite))
}
