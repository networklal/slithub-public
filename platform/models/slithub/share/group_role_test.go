// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package share

import (
	"testing"
	"time"

	"gitea.dev/models/db"
	slithub_role_model "gitea.dev/models/slithub/role"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGroupRoleCappedByShare(t *testing.T) {
	repo, u := load(t)
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "maintain", CreatedUnix: time.Now().Unix() - 60}))
	x := &slithub_role_model.Role{Scope: "repo", OwnerID: repo.ID, Name: "x", BaseRole: "developer", Permissions: slithub_role_model.PermManageDeployTokens}
	require.NoError(t, slithub_role_model.CreateRole(ctx, x))
	_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "repo", TargetID: repo.ID,
		PrincipalType: slithub_role_model.PrincipalGroup, PrincipalID: 3, RoleID: x.ID})
	require.NoError(t, err)
	_, ids, err := RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.Equal(t, []int64{x.ID}, ids, "a custom role within the max_role row is kept with its extra (X13-14: maintain holds manage_deploy_tokens)")
	_, ids, err = RolesFor(ctx, repo, u(8))
	require.NoError(t, err)
	assert.Empty(t, ids, "not a member of the receiving group")

	y := &slithub_role_model.Role{Scope: "repo", OwnerID: repo.ID, Name: "y", BaseRole: "owner"}
	require.NoError(t, slithub_role_model.CreateRole(ctx, y))
	_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "repo", TargetID: repo.ID,
		PrincipalType: slithub_role_model.PrincipalGroup, PrincipalID: 3, RoleID: y.ID})
	require.NoError(t, err)
	_, ids, err = RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.Empty(t, ids)
	keys, _, err := RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.Contains(t, keys, "maintain", "a base above max_role gives the max_role key")
	assert.NotContains(t, keys, "owner")
}

func TestGroupRoleIgnoredAfterReshare(t *testing.T) {
	repo, u := load(t)
	ctx := t.Context()
	_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "repo", TargetID: repo.ID,
		PrincipalType: slithub_role_model.PrincipalGroup, PrincipalID: 3, RoleKey: "developer"})
	require.NoError(t, err)
	// the share is newer than the assignment: it was removed and created again
	require.NoError(t, db.Insert(ctx, &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "owner", CreatedUnix: time.Now().Unix() + 100}))
	keys, _, err := RolesFor(ctx, repo, u(8))
	require.NoError(t, err)
	assert.Empty(t, keys)
	_, assigned, err := groupAssigned(ctx, &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "owner", CreatedUnix: time.Now().Unix() + 100})
	require.NoError(t, err)
	assert.Empty(t, assigned)
	gk, _, err := groupAssigned(ctx, &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "owner", CreatedUnix: 1})
	require.NoError(t, err)
	assert.Equal(t, []string{"developer"}, gk, "an assignment newer than the share counts")
}

// X21a finding 15: assigning again after a new share counts, although the role row is the old one.
func TestGroupRoleAssignedAgainAfterReshare(t *testing.T) {
	repo, u := load(t)
	ctx := t.Context()
	a := func() *slithub_role_model.Assignment {
		return &slithub_role_model.Assignment{TargetType: "repo", TargetID: repo.ID, PrincipalType: slithub_role_model.PrincipalGroup, PrincipalID: 3, RoleKey: "developer"}
	}
	_, err := slithub_role_model.SetAssignment(ctx, a())
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Exec("UPDATE slithub_role_assignment SET created_unix = ?", time.Now().Unix()-120)
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &Share{Kind: KindRepo, TargetID: repo.ID, GroupID: 3, MaxRole: "owner", CreatedUnix: time.Now().Unix() - 60}))
	keys, _, err := RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.NotContains(t, keys, "developer", "the old row does not count")
	_, err = slithub_role_model.SetAssignment(ctx, a())
	require.NoError(t, err)
	keys, _, err = RolesFor(ctx, repo, u(4))
	require.NoError(t, err)
	assert.Contains(t, keys, "developer")
}
