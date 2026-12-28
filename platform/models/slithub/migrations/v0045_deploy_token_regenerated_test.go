// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV45DeployTokenRegenerated(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v37CreateDeployToken(t.Context(), x))
	_, err = x.Insert(&v37DeployToken{KeyID: 7, Scopes: "read_repository"})
	require.NoError(t, err)

	indexes := func() []string {
		rows, err := x.QueryString("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'slithub_deploy_token' ORDER BY name")
		require.NoError(t, err)
		var out []string
		for _, r := range rows {
			out = append(out, r["name"])
		}
		return out
	}
	before := indexes()
	require.NotEmpty(t, before, "the unique index on key_id exists before the migration")

	require.NoError(t, v45DeployTokenRegenerated(t.Context(), x))
	require.NoError(t, v45DeployTokenRegenerated(t.Context(), x)) // safe to run twice

	rows, err := x.QueryInterface("SELECT key_id, scopes, regenerated_unix FROM slithub_deploy_token")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.EqualValues(t, 7, rows[0]["key_id"])
	assert.EqualValues(t, 0, rows[0]["regenerated_unix"], "a row written before the migration reads 0")
	assert.Equal(t, before, indexes(), "the unique index on key_id stays")
}
