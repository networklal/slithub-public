// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"gitea.dev/models/slithub/testdb"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV58CreateSnippet(t *testing.T) {
	driver, conn, err := testdb.ConnStr(filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	x, err := xorm.NewEngine(driver, conn)
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, x.DropTables("slithub_snippet"))
	require.NoError(t, v58CreateSnippet(t.Context(), x))

	tables, err := x.DBMetas()
	require.NoError(t, err)
	for _, table := range tables {
		if table.Name != "slithub_snippet" {
			continue
		}
		for _, col := range []string{"id", "slug", "owner_id", "title", "description", "visibility", "was_listed", "fork_id", "created_unix", "updated_unix"} {
			assert.NotNil(t, table.GetColumn(col), col)
		}
		_, err = x.Exec("INSERT INTO slithub_snippet (slug, owner_id, title, visibility) VALUES ('s', 1, 't', 'private')")
		require.NoError(t, err)
		n, err := x.Table("slithub_snippet").Where("was_listed = ?", false).Count()
		require.NoError(t, err)
		assert.EqualValues(t, 1, n, "was_listed defaults to false")
		return
	}
	t.Fatal("slithub_snippet was not created")
}
