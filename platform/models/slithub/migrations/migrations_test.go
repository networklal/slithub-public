// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	_ "gitea.dev/models/db" // registers the pure-Go sqlite3 driver

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
)

func TestMigrationList(t *testing.T) {
	seen := map[string]bool{}
	for i, m := range migrationList {
		assert.Equal(t, int64(i+1), m.version)
		assert.NotEmpty(t, m.description)
		assert.False(t, seen[m.description], "duplicate description %q", m.description)
		seen[m.description] = true
	}
}

func TestMigrate(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	n := int64(len(migrationList))

	check := func() {
		var versions []Version
		require.NoError(t, x.Find(&versions))
		require.Len(t, versions, 1)
		assert.Equal(t, int64(1), versions[0].ID)
		assert.Equal(t, n, versions[0].Version)
		var rows []slithubMigration
		require.NoError(t, x.Asc("version").Find(&rows))
		require.Len(t, rows, int(n))
		assert.Equal(t, "create slithub_migration", rows[0].Description)
	}

	require.NoError(t, Migrate(t.Context(), x))
	check()
	require.NoError(t, Migrate(t.Context(), x))
	check()

	_, err = x.Exec("UPDATE slithub_version SET version = ? WHERE id = 1", n+1)
	require.NoError(t, err)
	err = Migrate(t.Context(), x)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "newer")
}
