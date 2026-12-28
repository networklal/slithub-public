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

// TestV1CreateMigrationTable (X4-35 test debt): migration 1 creates slithub_migration and can run again.
func TestV1CreateMigrationTable(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	for range 2 {
		require.NoError(t, v1CreateMigrationTable(t.Context(), x))
	}
	ok, err := x.IsTableExist("slithub_migration")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&slithubMigration{Version: 1, Description: "migration table", AppliedUnix: 1})
	require.NoError(t, err)
	n, err := x.Count(new(slithubMigration))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}
