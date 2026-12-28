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

func TestV13CreateTeamRoles(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v13CreateTeamRoles(t.Context(), x))

	for _, tbl := range []string{"slithub_team_maintainer", "slithub_team_parent", "slithub_org_repo_role"} {
		ok, err := x.IsTableExist(tbl)
		require.NoError(t, err)
		assert.True(t, ok, tbl)
	}
	_, err = x.Insert(&v13TeamMaintainer{TeamID: 1, UID: 2, OrgID: 3})
	require.NoError(t, err)
	_, err = x.Insert(&v13TeamMaintainer{TeamID: 1, UID: 2, OrgID: 3})
	assert.Error(t, err)
	_, err = x.Insert(&v13TeamParent{TeamID: 5, ParentID: 6, OrgID: 3})
	require.NoError(t, err)
	_, err = x.Insert(&v13TeamParent{TeamID: 5, ParentID: 7, OrgID: 3})
	assert.Error(t, err)
}
