// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"gitea.dev/models/slithub/testdb"

	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV49CreateRepoVisibility(t *testing.T) {
	driver, conn, err := testdb.ConnStr(filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	x, err := xorm.NewEngine(driver, conn)
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, x.DropTables(new(v49RepoVisibility))) // PostgreSQL keeps the database between tests
	require.NoError(t, v49CreateRepoVisibility(t.Context(), x))
	require.NoError(t, v49CreateRepoVisibility(t.Context(), x)) // a second run changes nothing
	_, err = x.Insert(&v49RepoVisibility{RepoID: 1, Level: "internal"})
	require.NoError(t, err)
	_, err = x.Insert(&v49RepoVisibility{RepoID: 1, Level: "internal"})
	require.Error(t, err, "one row per repository")
}
