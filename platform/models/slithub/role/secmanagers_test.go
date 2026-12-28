// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role_test

import (
	"testing"

	"gitea.dev/models/db"
	slithub_role "gitea.dev/models/slithub/role"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInstanceSecurityManagerIDs(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	custom := &slithub_role.Role{Scope: slithub_role.ScopeInstance, Name: "sec", LowerName: "sec", BaseRole: slithub_role.KeySecurityManager}
	require.NoError(t, db.Insert(ctx, custom))
	assign(t, slithub_role.ScopeInstance, 0, slithub_role.PrincipalUser, 4, slithub_role.KeySecurityManager, 0)
	assign(t, slithub_role.ScopeInstance, 0, slithub_role.PrincipalUser, 2, "", custom.ID)
	assign(t, slithub_role.ScopeInstance, 0, slithub_role.PrincipalUser, 5, slithub_role.KeyInstanceOwnerMark, 0)
	assign(t, slithub_role.ScopeOrg, 3, slithub_role.PrincipalUser, 8, slithub_role.KeySecurityManager, 0)
	assign(t, slithub_role.ScopeRepo, 1, slithub_role.PrincipalUser, 9, slithub_role.KeySecurityManager, 0)
	ids, err := slithub_role.InstanceSecurityManagerIDs(ctx)
	require.NoError(t, err)
	assert.Equal(t, []int64{2, 4}, ids)
}
