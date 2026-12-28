// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV55CreatePlaceholder(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v55CreatePlaceholder(t.Context(), x))
	require.NoError(t, v55CreatePlaceholder(t.Context(), x)) // safe to run twice

	for _, table := range []string{"slithub_placeholder", "slithub_placeholder_membership", "slithub_placeholder_reassignment"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		require.True(t, ok, table)
	}
	_, err = x.Insert(&v55Reassignment{})
	require.NoError(t, err)
	_, err = x.Insert(&v55Reassignment{}) // NULL guards do not collide
	require.NoError(t, err)
}
