// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role_test

import (
	"testing"

	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_role "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: user 1 is a site administrator and a member of organisations 35 and 36, not of organisation 3.
const adminID = 1

func TestParseRoleKeyHyphenAlias(t *testing.T) {
	k, ok := slithub_role.ParseRoleKey("security-manager")
	assert.True(t, ok)
	assert.Equal(t, slithub_role.KeySecurityManager, k)
	sm, _ := slithub_role.Predefined(slithub_role.KeySecurityManager)
	assert.Equal(t, []string{slithub_role.PermManageSecurity}, sm.Perms)
	assert.False(t, slithub_role.ValidPermission(slithub_role.PermManageSecurity)) // not an extra of the closed set
	c := &slithub_role.Role{BaseRole: slithub_role.KeySecurityManager}
	assert.Contains(t, c.Row().Perms, slithub_role.PermManageSecurity) // a clone keeps it
}

func TestResolveInstanceSecurityManager(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	assign(t, slithub_role.ScopeInstance, 0, slithub_role.PrincipalUser, strangerID, slithub_role.KeySecurityManager, 0)
	for _, id := range []int64{orgRepoID, personalRepoID} {
		p := permOf(t, id, strangerID)
		assert.True(t, p.CanRead(unit.TypeCode), id)
		assert.False(t, p.CanWrite(unit.TypeCode), id)
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: strangerID})
		ok, err := slithub_role.HasRepoPermission(t.Context(), repo, u, slithub_role.PermManageSecurity)
		require.NoError(t, err)
		assert.True(t, ok, id)
	}
}

func TestInstanceMarkGrantsNothing(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	assign(t, slithub_role.ScopeInstance, 0, slithub_role.PrincipalUser, strangerID, slithub_role.KeyInstanceOwnerMark, 0)
	p := permOf(t, orgRepoID, strangerID)
	assert.Equal(t, perm.AccessModeNone, p.AccessMode)
	assert.False(t, p.CanRead(unit.TypeCode))
}

func TestInstanceOwnerView(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: adminID})
	orgRepo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: orgRepoID})
	personal := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: personalRepoID})

	assert.Same(t, admin, slithub_role.InstanceOwnerView(ctx, admin, orgRepo)) // unmarked administrator unchanged
	assign(t, slithub_role.ScopeInstance, 0, slithub_role.PrincipalUser, adminID, slithub_role.KeyInstanceOwnerMark, 0)
	v := slithub_role.InstanceOwnerView(ctx, admin, orgRepo)
	assert.False(t, v.IsAdmin)  // marked non-member demoted
	assert.True(t, admin.IsAdmin) // never written back
	assert.Same(t, admin, slithub_role.InstanceOwnerView(ctx, admin, personal)) // personal owner unchanged
	assert.False(t, slithub_role.BarredInstanceOwner(ctx, admin, 35))           // member
	assert.True(t, slithub_role.BarredTarget(ctx, admin, nil, nil, orgRepo))
	assert.False(t, slithub_role.BarredTarget(ctx, admin, nil, nil, nil)) // admin routes
	stranger := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: strangerID})
	assert.Same(t, stranger, slithub_role.InstanceOwnerView(ctx, stranger, orgRepo)) // non-administrator

	p := permOf(t, orgRepoID, adminID) // TestMarkedOwnerNoOrgRepoRead
	assert.False(t, p.CanRead(unit.TypeCode))
	p = permOf(t, personalRepoID, adminID)
	assert.True(t, p.IsAdmin())
}
