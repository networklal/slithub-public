// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo_test

import (
	"context"
	"slices"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_role "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCodeAccessibleIDsRespectRoleUnits (BR-IAM-04-001, SEC-S29b): a Guest or Planner role lists a private repository
// for the issue unit and for any unit, but not for code; a Reporter role (also a custom role on it) lists it for code.
func TestCodeAccessibleIDsRespectRoleUnits(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const repoID, ownerID = 2, 2 // private repository of user2
	user := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	assign := func(uid int64, key string, roleID int64) {
		a := &slithub_role.Assignment{TargetType: slithub_role.ScopeRepo, TargetID: repoID, PrincipalType: slithub_role.PrincipalUser, PrincipalID: uid, RoleKey: key, RoleID: roleID}
		require.NoError(t, db.Insert(ctx, a))
		t.Cleanup(func() { _, _ = db.GetEngine(context.Background()).ID(a.ID).Delete(new(slithub_role.Assignment)) })
	}
	custom := func(name, base string) int64 {
		r := &slithub_role.Role{Scope: slithub_role.ScopeRepo, OwnerID: repoID, Name: name, LowerName: name, BaseRole: base}
		require.NoError(t, db.Insert(ctx, r))
		t.Cleanup(func() { _, _ = db.GetEngine(context.Background()).ID(r.ID).Delete(new(slithub_role.Role)) })
		return r.ID
	}
	lists := func(u *user_model.User, t2 unit.Type) []int64 {
		ids, err := repo_model.SearchRepositoryIDsByCondition(ctx, repo_model.AccessibleRepositoryCondition(u, t2))
		require.NoError(t, err)
		return ids
	}
	code := func(u *user_model.User) (all, owner []int64) {
		var err error
		all, err = repo_model.FindUserCodeAccessibleRepoIDs(ctx, u)
		require.NoError(t, err)
		owner, err = repo_model.FindUserCodeAccessibleOwnerRepoIDs(ctx, ownerID, u)
		require.NoError(t, err)
		return all, owner
	}
	u1, u2, u3, u4, u5 := user(4), user(8), user(9), user(10), user(11)

	// (i) guard: none of the five reaches repository 2 before any assignment
	for _, u := range []*user_model.User{u1, u2, u3, u4, u5} {
		all, owner := code(u)
		assert.NotContains(t, all, int64(repoID))
		assert.NotContains(t, owner, int64(repoID))
		assert.NotContains(t, lists(u, unit.TypeInvalid), int64(repoID))
	}

	// (ii) Guest: no code listing; the issue unit and any unit still list it (the role is in force)
	assign(u1.ID, slithub_role.KeyGuest, 0)
	all, owner := code(u1)
	assert.NotContains(t, all, int64(repoID))
	assert.NotContains(t, owner, int64(repoID))
	assert.Contains(t, lists(u1, unit.TypeIssues), int64(repoID))
	assert.Contains(t, lists(u1, unit.TypeInvalid), int64(repoID))

	// (iii) Planner
	assign(u2.ID, slithub_role.KeyPlanner, 0)
	all, owner = code(u2)
	assert.NotContains(t, all, int64(repoID))
	assert.NotContains(t, owner, int64(repoID))

	// (iv) Reporter, a custom role on reporter (listed) and one on guest (not listed)
	assign(u3.ID, slithub_role.KeyReporter, 0)
	all, owner = code(u3)
	assert.Contains(t, all, int64(repoID))
	assert.Contains(t, owner, int64(repoID))
	assign(u4.ID, "", custom("on-reporter", slithub_role.KeyReporter))
	all, owner = code(u4)
	assert.Contains(t, all, int64(repoID))
	assert.Contains(t, owner, int64(repoID))
	assign(u5.ID, "", custom("on-guest", slithub_role.KeyGuest))
	all, owner = code(u5)
	assert.NotContains(t, all, int64(repoID))
	assert.NotContains(t, owner, int64(repoID))

	// (v) the Actions owner list
	actions := func(u *user_model.User) bool {
		ids, err := repo_model.SearchRepositoryIDsByCondition(ctx, repo_model.UserActionsAccessibleOwnerRepoCond(ownerID, u, false))
		require.NoError(t, err)
		return slices.Contains(ids, int64(repoID))
	}
	assert.False(t, actions(u1))
	assert.True(t, actions(u3))
}
