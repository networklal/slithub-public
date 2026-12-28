// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"testing"

	"gitea.dev/models/db"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func addDirGroup(t *testing.T, name string) *slithub_role_model.DirGroup {
	t.Helper()
	_, err := db.GetEngine(t.Context()).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (2, ?, ?, ?, '{}', 1, 1)", name, true, false)
	require.NoError(t, err)
	var id int64
	_, err = db.GetEngine(t.Context()).Table("login_source").Where("name = ?", name).Cols("id").Get(&id)
	require.NoError(t, err)
	g, err := slithub_role_model.GetOrCreateDirGroup(t.Context(), id, "devs", 1)
	require.NoError(t, err)
	return g
}

func TestListAssignmentsAllKinds(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	r := mustCreate(t, user(t, 1), OrgScope(3), "lister", "developer")
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: r.ID}))
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "team", TeamID: 2}, RoleRef{ID: r.ID}))
	g := addDirGroup(t, "ldap-l")
	_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: slithub_role_model.PrincipalDirGroup, PrincipalID: g.ID, RoleID: r.ID})
	require.NoError(t, err)
	rows, total, err := ListRoleAssignments(ctx, user(t, 2), OrgScope(3), RoleRef{ID: r.ID}, db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)
	kinds := map[string]string{}
	for _, row := range rows {
		kinds[row.PrincipalType] = row.Principal
	}
	assert.Equal(t, user(t, 8).Name, kinds["user"])
	assert.NotEmpty(t, kinds["team"])
	assert.Equal(t, "ldap-l:devs", kinds["dirgroup"])

	// developer at organisation 3 lists the write collaboration of user 2 on repository 3 (fixture)
	rows, _, err = ListRoleAssignments(ctx, user(t, 2), OrgScope(3), RoleRef{Key: "developer"}, db.ListOptions{})
	require.NoError(t, err)
	found := false
	for _, row := range rows {
		found = found || (row.Source == SourceCollaboration && row.TargetID == 3 && row.PrincipalID == 2)
	}
	assert.True(t, found)
}

func TestListAssignmentsRefusesPlainMember(t *testing.T) {
	prepare(t)
	_, _, err := ListRoleAssignments(t.Context(), user(t, 8), OrgScope(3), RoleRef{Key: "developer"}, db.ListOptions{})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule list_assignments")
}

func TestDirGroupAssignCapped(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	d := mustCreate(t, user(t, 1), OrgScope(3), "delegate", "developer", slithub_role_model.PermAssignRoles)
	require.NoError(t, Assign(ctx, user(t, 1), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{ID: d.ID}))
	_, err := AssignDirGroup(ctx, user(t, 8), OrgScope(3), "saml-x", "g", RoleRef{Key: "owner"})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule assign_cap")
	_, err = AssignDirGroup(ctx, user(t, 8), OrgScope(3), "no-such-source", "g", RoleRef{Key: "reporter"})
	require.ErrorIs(t, err, util.ErrUnprocessableContent, "the cap passed; the unknown source is refused next")
	assert.Contains(t, err.Error(), "source: rule exists")
}

func TestUnassignByIDOtherScope404(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, Assign(ctx, user(t, 2), OrgScope(3), Principal{Type: "user", Name: user(t, 8).Name}, RoleRef{Key: "guest"}))
	a, err := slithub_role_model.GetAssignment(ctx, "org", 3, "user", 8)
	require.NoError(t, err)
	require.NotNil(t, a)
	err = UnassignByID(ctx, user(t, 1), OrgScope(6), RoleRef{Key: "guest"}, a.ID)
	require.ErrorIs(t, err, util.ErrNotExist)
	require.NoError(t, UnassignByID(ctx, user(t, 2), OrgScope(3), RoleRef{Key: "guest"}, a.ID))
	a, err = slithub_role_model.GetAssignment(ctx, "org", 3, "user", 8)
	require.NoError(t, err)
	assert.Nil(t, a)
}

func TestCanAssign(t *testing.T) {
	prepare(t)
	assert.True(t, CanAssign(t.Context(), user(t, 1), OrgScope(3)), "site administrator")
	assert.True(t, CanAssign(t.Context(), user(t, 2), OrgScope(3)), "owner")
	assert.False(t, CanAssign(t.Context(), user(t, 8), OrgScope(3)), "no path")
}
