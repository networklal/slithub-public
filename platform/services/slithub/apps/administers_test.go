// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"net/http"
	"testing"

	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// X15-17: the install-request rule reads the permission the install check reads, so a repository administrator by
// a role row may request; a plain member and a maintain role (write) are refused without a repository name.
func TestInstallRequestAdminReadsRolePermission(t *testing.T) {
	prep(t)
	ctx := t.Context()
	org3 := loadUser(t, 3)
	role := func(uid int64, key string) {
		_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: 3, PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: uid, RoleKey: key, CreatedBy: 2})
		require.NoError(t, err)
	}
	role(5, slithub_role_model.KeyOwner)
	role(10, slithub_role_model.KeyMaintain)
	who := registry.AppsRequestRepoAdmins
	require.NoError(t, refuseWhoBeforeNames(ctx, loadUser(t, 5), org3, who))
	for _, uid := range []int64{4, 10} {
		err := refuseWhoBeforeNames(ctx, loadUser(t, uid), org3, who)
		require.Error(t, err, uid)
		assert.Equal(t, http.StatusForbidden, status(t, err), uid)
		assert.Contains(t, err.Error(), "only repository administrators may request apps in org3", uid)
	}
}
