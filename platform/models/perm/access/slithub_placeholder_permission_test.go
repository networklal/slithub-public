// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package access_test // slithub: BR-MIG-04-001

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlaceholderNoPermission(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 32}) // public, owned by org3
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repo.ID).Cols("anonymous_access_mode", "everyone_access_mode").
		Update(&repo_model.RepoUnit{AnonymousAccessMode: perm_model.AccessModeRead, EveryoneAccessMode: perm_model.AccessModeRead})
	require.NoError(t, err)
	ph := &user_model.User{Name: "x-placeholder", Email: "x-placeholder@example.com", Type: user_model.UserTypeRemoteUser}
	require.NoError(t, user_model.AdminCreateUser(ctx, ph, &user_model.Meta{}))
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: repo.ID, UserID: ph.ID, Mode: perm_model.AccessModeAdmin}))
	require.NoError(t, db.Insert(ctx, &access_model.Access{RepoID: repo.ID, UserID: ph.ID, Mode: perm_model.AccessModeAdmin}))

	team := &organization.Team{OrgID: repo.OwnerID, Name: "ph-team", LowerName: "ph-team", AccessMode: perm_model.AccessModeAdmin}
	require.NoError(t, db.Insert(ctx, team))
	require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: repo.OwnerID, TeamID: team.ID, UID: ph.ID},
		&organization.TeamRepo{OrgID: repo.OwnerID, TeamID: team.ID, RepoID: repo.ID},
		&organization.TeamUnit{OrgID: repo.OwnerID, TeamID: team.ID, Type: unit.TypeCode, AccessMode: perm_model.AccessModeAdmin},
		&slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: repo.ID, PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: ph.ID, RoleKey: slithub_role_model.KeyDeveloper}))

	perm, err := access_model.GetIndividualUserRepoPermission(ctx, repo, ph)
	require.NoError(t, err)
	assert.Equal(t, perm_model.AccessModeNone, perm.AccessMode)
	for _, u := range unit.AllRepoUnitTypes {
		assert.False(t, perm.CanRead(u), "unit %d", u)
	}
	assert.False(t, perm.HasAnyUnitAccessOrPublicAccess())

	control, err := access_model.GetIndividualUserRepoPermission(ctx, repo, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5}))
	require.NoError(t, err)
	assert.True(t, control.CanRead(unit.TypeCode))
}
