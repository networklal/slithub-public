// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role_test

import (
	"testing"

	"gitea.dev/models/db"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addSource inserts an LDAP login source row; only its ID and is_active matter to the directory-group model.
func addSource(t *testing.T, name string) int64 {
	t.Helper()
	_, err := db.GetEngine(t.Context()).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (2, ?, ?, ?, '{}', 1, 1)", name, true, false)
	require.NoError(t, err)
	var id int64
	_, err = db.GetEngine(t.Context()).Table("login_source").Where("name = ?", name).Cols("id").Get(&id)
	require.NoError(t, err)
	return id
}

func mapDevs(t *testing.T, src int64) *slithub_role_model.DirGroup {
	t.Helper()
	g, err := slithub_role_model.GetOrCreateDirGroup(t.Context(), src, "CN=Devs", 1)
	require.NoError(t, err)
	_, err = slithub_role_model.SetAssignment(t.Context(), &slithub_role_model.Assignment{TargetType: "org", TargetID: 3,
		PrincipalType: slithub_role_model.PrincipalDirGroup, PrincipalID: g.ID, RoleKey: "developer"})
	require.NoError(t, err)
	return g
}

func TestDirMemberResolves(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	src := addSource(t, "dir-a")
	mapDevs(t, src)
	assert.True(t, slithub_role_model.SourceHasMap(t.Context(), src))
	_, _, err := slithub_role_model.SetDirMembers(t.Context(), 8, src, []string{"cn=devs"})
	require.NoError(t, err)
	member(t, 8, 3) // D-148 precondition (A-154): an organisation-scope directory-group row reaches members only
	g, err := slithub_role_model.ResolveOrgRole(t.Context(), 3, 8)
	require.NoError(t, err)
	assert.True(t, g.Found, "a member of the mapped group holds the role")
	g, err = slithub_role_model.ResolveOrgRole(t.Context(), 3, 12)
	require.NoError(t, err)
	assert.False(t, g.Found, "a non-member does not")
}

func TestDirMemberIgnoredForInactiveSource(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	src := addSource(t, "dir-b")
	mapDevs(t, src)
	_, _, err := slithub_role_model.SetDirMembers(t.Context(), 8, src, []string{"cn=devs"})
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).Exec("UPDATE login_source SET is_active = ? WHERE id = ?", false, src)
	require.NoError(t, err)
	g, err := slithub_role_model.ResolveOrgRole(t.Context(), 3, 8)
	require.NoError(t, err)
	assert.False(t, g.Found)
}

func TestSetDirMembersReplaces(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	src := addSource(t, "dir-c")
	mapDevs(t, src)
	before, after, err := slithub_role_model.SetDirMembers(t.Context(), 8, src, []string{"cn=devs"})
	require.NoError(t, err)
	assert.Empty(t, before)
	assert.Equal(t, []string{"cn=devs"}, after)
	before, after, err = slithub_role_model.SetDirMembers(t.Context(), 8, src, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"cn=devs"}, before)
	assert.Empty(t, after)
	n, err := db.GetEngine(t.Context()).Table("slithub_role_dirmember").Where("user_id = 8").Count()
	require.NoError(t, err)
	assert.Zero(t, n)
}
