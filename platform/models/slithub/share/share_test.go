// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package share

import (
	"testing"
	"time"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: organisation 3 (receiving group): user 2 owner, user 4 in the write team team1 (maintainer), user 8 no
// row; repository 1 belongs to user 2.
func load(t *testing.T) (*repo_model.Repository, func(id int64) *user_model.User) {
	require.NoError(t, unittest.PrepareTestDatabase())
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}), func(id int64) *user_model.User {
		return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
	}
}

func TestRolesForCapsToMaxRole(t *testing.T) {
	repo, u := load(t)
	require.NoError(t, db.Insert(t.Context(), &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "guest"}))
	keys, _, err := RolesFor(t.Context(), repo, u(4))
	require.NoError(t, err)
	assert.Equal(t, []string{"guest"}, keys, "a maintainer of the shared group is capped at guest")
	keys, _, err = RolesFor(t.Context(), repo, u(8))
	require.NoError(t, err)
	assert.Empty(t, keys, "a user outside the receiving group gets nothing")

	s, err := GetShare(t.Context(), KindRepo, repo.ID, 3)
	require.NoError(t, err)
	s.MaxRole = "developer"
	require.NoError(t, SaveShare(t.Context(), s))
	keys, _, err = RolesFor(t.Context(), repo, u(2))
	require.NoError(t, err)
	assert.Equal(t, []string{"developer"}, keys, "an owner of the receiving group with a Developer share gets developer")
	keys, _, err = RolesFor(t.Context(), repo, u(4))
	require.NoError(t, err)
	assert.Equal(t, []string{"developer"}, keys, "maintain capped at developer")
}

func TestRolesForIgnoresExpiredShares(t *testing.T) {
	repo, u := load(t)
	require.NoError(t, db.Insert(t.Context(), &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "owner", ExpiresUnix: time.Now().Add(-time.Hour).Unix()}))
	keys, _, err := RolesFor(t.Context(), repo, u(2))
	require.NoError(t, err)
	assert.Empty(t, keys)
	expired, err := ExpiredShares(t.Context())
	require.NoError(t, err)
	assert.Len(t, expired, 1)
}

func TestRolesForNoUser(t *testing.T) {
	repo, _ := load(t)
	keys, _, err := RolesFor(t.Context(), repo, nil)
	require.NoError(t, err)
	assert.Nil(t, keys)
}

func TestPreventingOrgAndPolicy(t *testing.T) {
	load(t)
	require.NoError(t, SetPolicy(t.Context(), 3, true, 2))
	id, err := PreventingOrg(t.Context(), []int64{7, 3})
	require.NoError(t, err)
	assert.EqualValues(t, 3, id)
	require.NoError(t, SetPolicy(t.Context(), 3, false, 2))
	on, err := PreventSharing(t.Context(), 3)
	require.NoError(t, err)
	assert.False(t, on)
}

// TestRolesForRestrictedOwnRowsOnly: S31 :35, :89: a restricted account counts only its rows in the
// receiving group itself, never an ancestor's.
func TestRolesForRestrictedOwnRowsOnly(t *testing.T) {
	repo, u := load(t)
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: 3, Segment: "c", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	require.NoError(t, db.Insert(t.Context(), &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 17, MaxRole: "developer"}))
	u4 := u(4)
	keys, _, err := RolesFor(t.Context(), repo, u4)
	require.NoError(t, err)
	assert.NotEmpty(t, keys, "an unrestricted member of the parent group")
	u4.IsRestricted = true
	keys, _, err = RolesFor(t.Context(), repo, u4)
	require.NoError(t, err)
	assert.Empty(t, keys, "a restricted account does not inherit the parent group's rows")
	u15 := u(15)
	u15.IsRestricted = true
	keys, _, err = RolesFor(t.Context(), repo, u15)
	require.NoError(t, err)
	// user 15 is in the Owners team of organisation 17 (fixtures): Owner capped at the Developer share
	assert.Equal(t, []string{"developer"}, keys, "a restricted member of the receiving group itself")
}

// TestShareCapCustomRoleSubset: X13-14, A-138: a custom role through a share applies only within the max_role row.
func TestShareCapCustomRoleSubset(t *testing.T) {
	repo, u := load(t)
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "maintain"}))
	mk := func(name, base, extra string) *slithub_role_model.Role {
		r := &slithub_role_model.Role{Scope: slithub_role_model.ScopeRepo, OwnerID: repo.ID, Name: name, BaseRole: base}
		r.SetPermissions([]string{extra})
		require.NoError(t, slithub_role_model.CreateRole(ctx, r))
		return r
	}
	bind := func(r *slithub_role_model.Role) {
		_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: repo.ID,
			PrincipalType: slithub_role_model.PrincipalGroup, PrincipalID: 3, RoleID: r.ID, CreatedBy: 2})
		require.NoError(t, err)
	}
	bind(mk("dev-assign", "developer", slithub_role_model.PermAssignRoles))
	_, ids, err := RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.Empty(t, ids, "developer + assign_roles is not within maintain")
	keys, _, err := RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.Contains(t, keys, "maintain")

	ok := mk("rep-tokens", "reporter", slithub_role_model.PermManageDeployTokens)
	bind(ok)
	_, ids, err = RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.Equal(t, []int64{ok.ID}, ids, "reporter + manage_deploy_tokens is within maintain")
}

// X15-22 (c): a predefined role assigned to the invited group resolves within the share maximum on every axis.
func TestPredefinedShareRoleWithinAtResolve(t *testing.T) {
	repo, u := load(t)
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: slithub_role_model.KeyDeveloper}))
	_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: repo.ID,
		PrincipalType: slithub_role_model.PrincipalGroup, PrincipalID: 3, RoleKey: slithub_role_model.KeyTriage, CreatedBy: 1})
	require.NoError(t, err)
	keys, _, err := RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.Contains(t, keys, slithub_role_model.KeyTriage, "triage is within developer")

	s, err := GetShare(ctx, KindRepo, repo.ID, 3)
	require.NoError(t, err)
	s.MaxRole = slithub_role_model.KeySecurityManager
	require.NoError(t, SaveShare(ctx, s))
	keys, _, err = RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.Contains(t, keys, slithub_role_model.KeySecurityManager)
	assert.NotContains(t, keys, slithub_role_model.KeyTriage, "triage writes issues and pulls, which security_manager does not")
}
