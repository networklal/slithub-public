// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeAdmin(t *testing.T, id int64) *user_model.User {
	t.Helper()
	_, err := db.GetEngine(t.Context()).ID(id).Cols("is_admin").Update(&user_model.User{IsAdmin: true})
	require.NoError(t, err)
	return user(t, id)
}

func TestAssignInstanceAllowedKeys(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	require.NoError(t, AssignInstance(t.Context(), admin, RoleRef{Key: slithub_role_model.KeySecurityManager}, "user8"))
	a, err := slithub_role_model.GetAssignment(t.Context(), slithub_role_model.ScopeInstance, 0, slithub_role_model.PrincipalUser, 8)
	require.NoError(t, err)
	require.NotNil(t, a)
	assert.ErrorIs(t, AssignInstance(t.Context(), admin, RoleRef{Key: slithub_role_model.KeyDeveloper}, "user8"), util_unprocessable())
	custom := mustCreate(t, admin, InstanceScope(), "sec-clone", slithub_role_model.KeySecurityManager)
	require.NoError(t, AssignInstance(t.Context(), admin, RoleRef{ID: custom.ID}, "user12"))
	dev := mustCreate(t, admin, InstanceScope(), "dev-inst", slithub_role_model.KeyDeveloper)
	assert.ErrorIs(t, AssignInstance(t.Context(), admin, RoleRef{ID: dev.ID}, "user12"), util_unprocessable())
	assert.ErrorIs(t, AssignInstance(t.Context(), admin, RoleRef{Key: slithub_role_model.KeySecurityManager}, "nobody-here"), errUserNotFound)
	assert.ErrorIs(t, AssignInstance(t.Context(), admin, RoleRef{Key: slithub_role_model.KeySecurityManager}, "user1"), errInstanceSelf)
	require.NoError(t, UnassignInstance(t.Context(), admin, RoleRef{Key: slithub_role_model.KeySecurityManager}, "user8"))
	assert.ErrorIs(t, UnassignInstance(t.Context(), admin, RoleRef{Key: slithub_role_model.KeySecurityManager}, "user8"), errAssignmentMissing)
	assert.ErrorIs(t, AssignInstance(t.Context(), user(t, 2), RoleRef{Key: slithub_role_model.KeySecurityManager}, "user8"), errAssignRoles)
}

func util_unprocessable() error { return errInstanceAssignable }

func TestInstanceOwnerMarkRules(t *testing.T) {
	prepare(t)
	admin := user(t, 1)
	mark := RoleRef{Key: slithub_role_model.KeyInstanceOwnerMark}
	assert.ErrorIs(t, AssignInstance(t.Context(), admin, mark, "user8"), errMarkSiteAdmin)
	assert.ErrorIs(t, AssignInstance(t.Context(), admin, mark, "user1"), errInstanceSelf)
	makeAdmin(t, 2)
	require.NoError(t, AssignInstance(t.Context(), admin, mark, "user2"))
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionInstanceOwnerSet})
	marked := user(t, 2)
	makeAdmin(t, 12)
	assert.ErrorIs(t, AssignInstance(t.Context(), marked, mark, "user12"), errMarkedDoer)

	// A marked owner does not lift his own mark by deleting its assignment row (security review r1).
	own, err := slithub_role_model.GetAssignment(t.Context(), slithub_role_model.ScopeInstance, 0, slithub_role_model.PrincipalUser, 2)
	require.NoError(t, err)
	require.NotNil(t, own)
	assert.ErrorIs(t, UnassignByID(t.Context(), marked, InstanceScope(), mark, own.ID), errMarkByRow)
	assert.ErrorIs(t, UnassignByID(t.Context(), admin, InstanceScope(), mark, own.ID), errMarkByRow)
	has, err := slithub_role_model.HasMark(t.Context(), 2)
	require.NoError(t, err)
	assert.True(t, has)

	// A security manager row over the mark is a mark change: a marked doer is refused, an unmarked one records it.
	require.NoError(t, AssignInstance(t.Context(), admin, mark, "user12"))
	sm := RoleRef{Key: slithub_role_model.KeySecurityManager}
	assert.ErrorIs(t, AssignInstance(t.Context(), marked, sm, "user12"), errMarkedDoer)
	has, err = slithub_role_model.HasMark(t.Context(), 12)
	require.NoError(t, err)
	assert.True(t, has)
	require.NoError(t, AssignInstance(t.Context(), admin, sm, "user12"))
	has, err = slithub_role_model.HasMark(t.Context(), 12)
	require.NoError(t, err)
	assert.False(t, has)
	assert.Equal(t, 3, unittest.GetCount(t, &audit_model.Event{Action: ActionInstanceOwnerSet}))
	require.NoError(t, AssignInstance(t.Context(), admin, mark, "user12")) // the mark over the security manager row
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionRoleUnassign})
	require.NoError(t, UnassignInstance(t.Context(), admin, mark, "user2"))
}

func TestAuthorityBarredOwner(t *testing.T) {
	prepare(t)
	admin := user(t, 1) // not a member of organisation 3
	full, _, err := authority(t.Context(), admin, OrgScope(3))
	require.NoError(t, err)
	assert.True(t, full)
	_, err = slithub_role_model.SetAssignment(t.Context(), &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeInstance,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 1, RoleKey: slithub_role_model.KeyInstanceOwnerMark, CreatedBy: 2})
	require.NoError(t, err)
	full, _, err = authority(t.Context(), admin, OrgScope(3))
	require.NoError(t, err)
	assert.False(t, full)
	full, _, err = authority(t.Context(), admin, InstanceScope())
	require.NoError(t, err)
	assert.True(t, full) // the console stays
}
