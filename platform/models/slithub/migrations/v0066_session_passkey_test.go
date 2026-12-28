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

func TestV66SessionPasskey(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, x.Sync(new(sessionV11)))
	_, err = x.Insert(&sessionV11{UserID: 7})
	require.NoError(t, err)

	indexes := func() []string {
		rows, err := x.QueryString("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'slithub_session' ORDER BY name")
		require.NoError(t, err)
		var out []string
		for _, r := range rows {
			out = append(out, r["name"])
		}
		return out
	}
	before := indexes()
	require.NotEmpty(t, before)

	require.NoError(t, v66SessionPasskey(t.Context(), x))
	require.NoError(t, v66SessionPasskey(t.Context(), x)) // safe to run twice

	rows := []*sessionV66{}
	require.NoError(t, x.Find(&rows))
	require.Len(t, rows, 1)
	assert.EqualValues(t, 7, rows[0].UserID)
	assert.False(t, rows[0].Passkey, "a row written before the migration reads false")
	assert.Equal(t, before, indexes(), "the indexes stay")
}
