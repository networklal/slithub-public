// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role_test

import (
	"slices"
	"testing"

	"gitea.dev/models/perm"
	slithub_role "gitea.dev/models/slithub/role"
	"gitea.dev/models/slithub/role/rolecond"
	"gitea.dev/models/unit"

	"github.com/stretchr/testify/assert"
)

func TestParseRoleKey(t *testing.T) {
	for in, want := range map[string]string{
		"minimal": "minimal", "Guest": "guest", "read": "reporter", "write": "developer", "admin": "owner",
		" triage ": "triage", "security_manager": "security_manager", "security-manager": "security_manager", "maintain": "maintain", "owner": "owner",
	} {
		got, ok := slithub_role.ParseRoleKey(in)
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"auditor", "maintainer", "", "superuser"} {
		_, ok := slithub_role.ParseRoleKey(in)
		assert.False(t, ok, in)
	}
}

func TestMatrixOrdered(t *testing.T) {
	rows := slithub_role.Matrix()
	assert.Len(t, rows, 9)
	var prev *slithub_role.Row
	for i := range rows {
		r := rows[i]
		assert.Equal(t, i, r.Rank, r.Key)
		if slices.Contains(slithub_role.Specialised, r.Key) {
			continue
		}
		if prev != nil {
			for _, u := range slithub_role.MatrixUnits {
				assert.GreaterOrEqual(t, r.UnitMode(u), prev.UnitMode(u), "%s over %s on unit %d", r.Key, prev.Key, u)
			}
			for _, p := range prev.Perms {
				assert.Contains(t, r.Perms, p, r.Key)
			}
		}
		prev = &rows[i]
	}
	sm, _ := slithub_role.Predefined(slithub_role.KeySecurityManager)
	for _, u := range slithub_role.MatrixUnits {
		assert.LessOrEqual(t, sm.UnitMode(u), perm.AccessModeRead)
	}
	assert.Equal(t, []string{slithub_role.KeyPlanner, slithub_role.KeySecurityManager}, slithub_role.Specialised)
}

func TestRowWithin(t *testing.T) {
	row := func(k string) slithub_role.Row { r, _ := slithub_role.Predefined(k); return r }
	custom := func(base string, perms ...string) slithub_role.Row {
		c := &slithub_role.Role{Name: "c", BaseRole: base}
		c.SetPermissions(perms)
		return c.Row()
	}
	assert.False(t, row(slithub_role.KeyPlanner).Within(row(slithub_role.KeyReporter)), "planner writes issues")
	assert.False(t, custom(slithub_role.KeyDeveloper, slithub_role.PermAssignRoles).Within(row(slithub_role.KeyMaintain)))
	assert.True(t, row(slithub_role.KeyReporter).Within(row(slithub_role.KeyMaintain)))
	assert.True(t, custom(slithub_role.KeyReporter, slithub_role.PermManageDeployTokens).Within(row(slithub_role.KeyMaintain)))
}

func TestModeKeysInverse(t *testing.T) {
	for _, m := range []perm.AccessMode{perm.AccessModeRead, perm.AccessModeWrite, perm.AccessModeAdmin} {
		got, ok := slithub_role.KeyMode(slithub_role.ModeKeys[m])
		assert.True(t, ok)
		assert.Equal(t, m, got)
	}
	_, ok := slithub_role.KeyMode("maintain")
	assert.False(t, ok)
}

func TestReadKeysMatchMatrix(t *testing.T) {
	var want []string
	for _, r := range slithub_role.Matrix() {
		for _, u := range slithub_role.MatrixUnits {
			if r.UnitMode(u) >= perm.AccessModeRead {
				want = append(want, r.Key)
				break
			}
		}
	}
	assert.Equal(t, want, rolecond.ReadKeys)
}

func TestUnitReadKeysMatchMatrix(t *testing.T) {
	assert.Equal(t, rolecond.ReadKeys, rolecond.UnitReadKeys(unit.TypeInvalid))
	for _, ut := range unit.AllRepoUnitTypes {
		var want []string
		for _, r := range slithub_role.Matrix() {
			if r.UnitMode(ut) >= perm.AccessModeRead {
				want = append(want, r.Key)
			}
		}
		assert.Equal(t, want, rolecond.UnitReadKeys(ut), "unit %v", ut)
	}
}
