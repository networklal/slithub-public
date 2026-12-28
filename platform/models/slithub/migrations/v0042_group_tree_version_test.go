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

func TestV42CreateGroupTreeVersion(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v42CreateGroupTreeVersion(t.Context(), x))
	require.NoError(t, v42CreateGroupTreeVersion(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_group_tree_version")
	require.NoError(t, err)
	assert.True(t, ok)
	var rows []v42GroupTreeVersion
	require.NoError(t, x.Find(&rows))
	require.Len(t, rows, 1)
	assert.Equal(t, int64(1), rows[0].ID)
	assert.Equal(t, int64(0), rows[0].Version)

	_, err = x.ID(1).Update(&v42GroupTreeVersion{Version: 5})
	require.NoError(t, err)
	require.NoError(t, v42CreateGroupTreeVersion(t.Context(), x))
	rows = nil
	require.NoError(t, x.Find(&rows))
	require.Len(t, rows, 1)
	assert.Equal(t, int64(5), rows[0].Version, "a rerun keeps the counter")
}
