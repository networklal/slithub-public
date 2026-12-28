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

func TestV48AddErasureNames(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v7CreateErasure(t.Context(), x))
	indexes := func() []map[string]string {
		rows, err := x.QueryString("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'slithub_erasure' ORDER BY name")
		require.NoError(t, err)
		return rows
	}
	before := indexes()
	require.NotEmpty(t, before)

	require.NoError(t, v48AddErasureNames(t.Context(), x))
	require.NoError(t, v48AddErasureNames(t.Context(), x)) // safe to run twice

	assert.Equal(t, before, indexes())
	_, err = x.QueryString("SELECT names FROM slithub_erasure")
	require.NoError(t, err)
}
