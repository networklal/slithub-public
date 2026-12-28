// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
)

func TestV25CreateRoles(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v25CreateRoles(t.Context(), x))

	for _, name := range []string{"slithub_role", "slithub_role_assignment"} {
		ok, err := x.IsTableExist(name)
		require.NoError(t, err)
		assert.True(t, ok, name)
	}
	_, err = x.Insert(&v25Role{Scope: "org", OwnerID: 3, Name: "R", LowerName: "r", BaseRole: "developer"})
	require.NoError(t, err)
	_, err = x.Insert(&v25Role{Scope: "org", OwnerID: 3, Name: "r", LowerName: "r", BaseRole: "guest"})
	assert.Error(t, err, "unique (scope, owner_id, lower_name)")
	_, err = x.Insert(&v25RoleAssignment{TargetType: "repo", TargetID: 1, PrincipalType: "user", PrincipalID: 2, RoleKey: "triage"})
	require.NoError(t, err)
	_, err = x.Insert(&v25RoleAssignment{TargetType: "repo", TargetID: 1, PrincipalType: "user", PrincipalID: 2, RoleKey: "guest"})
	assert.Error(t, err, "one role per principal per target")
}
