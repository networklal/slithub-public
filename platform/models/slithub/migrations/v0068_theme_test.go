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

type v68tUser struct {
	ID    int64  `xorm:"pk autoincr"`
	Theme string `xorm:"NOT NULL DEFAULT ''"`
}

func (v68tUser) TableName() string { return "user" }

func TestV68Theme(t *testing.T) {
	driver, conn, err := testdb.ConnStr(filepath.Join(t.TempDir(), "s.db")) // PostgreSQL too: "user" is a reserved word there
	require.NoError(t, err)
	x, err := xorm.NewEngine(driver, conn)
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v68Theme(t.Context(), x), "table missing")

	require.NoError(t, x.Sync(new(v68tUser)))
	before := []string{
		"gitea-auto", "gitea-light", "gitea-dark",
		"gitea-auto-protanopia-deuteranopia", "gitea-light-protanopia-deuteranopia", "gitea-dark-protanopia-deuteranopia",
		"gitea-auto-tritanopia", "gitea-light-tritanopia", "gitea-dark-tritanopia",
		"", "unknown",
	}
	for i, theme := range before {
		_, err := x.Insert(&v68tUser{ID: int64(i + 1), Theme: theme})
		require.NoError(t, err)
	}
	want := append([]string{"slithub-auto", "slithub-light", "slithub-dark"}, before[3:]...)
	for range 2 { // the second run changes nothing
		require.NoError(t, v68Theme(t.Context(), x))
		var got []string
		require.NoError(t, x.Table("user").Asc("id").Cols("theme").Find(&got))
		assert.Equal(t, want, got)
	}
}
