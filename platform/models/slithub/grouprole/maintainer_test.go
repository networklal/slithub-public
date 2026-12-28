// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouprole

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMaintainerNeedsCodeWrite (X-05, D8): a team created with units (authorize none) makes its members
// Maintainers only with write on the code unit. Rows are inserted by table name: this package may not import
// models/organization.
func TestMaintainerNeedsCodeWrite(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	e := db.GetEngine(ctx)
	const orgID, teamID = int64(26), int64(9001)
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	_, err := e.Table("team").Insert(map[string]any{"id": teamID, "org_id": orgID, "lower_name": "units", "name": "units", "authorize": int(perm.AccessModeNone)})
	require.NoError(t, err)
	_, err = e.Table("team_user").Insert(map[string]any{"org_id": orgID, "team_id": teamID, "uid": u.ID})
	require.NoError(t, err)
	_, err = e.Table("team_unit").Insert(map[string]any{"org_id": orgID, "team_id": teamID, "type": int(unit.TypeIssues), "access_mode": int(perm.AccessModeWrite)})
	require.NoError(t, err)

	ok, err := IsMaintainer(ctx, u, orgID)
	require.NoError(t, err)
	assert.False(t, ok, "write on issues only")

	_, err = e.Table("team_unit").Insert(map[string]any{"org_id": orgID, "team_id": teamID, "type": int(unit.TypeCode), "access_mode": int(perm.AccessModeWrite)})
	require.NoError(t, err)
	ok, err = IsMaintainer(ctx, u, orgID)
	require.NoError(t, err)
	assert.True(t, ok, "write on code")
}
