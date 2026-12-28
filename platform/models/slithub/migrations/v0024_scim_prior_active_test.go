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

func TestV24AddSCIMPriorActive(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v22CreateSCIM(t.Context(), x))
	_, err = x.Insert(&v22SCIMMapping{Kind: "user", LocalID: 7, CreatedUnix: 1, UpdatedUnix: 1})
	require.NoError(t, err)

	require.NoError(t, v24AddSCIMPriorActive(t.Context(), x))
	require.NoError(t, v24AddSCIMPriorActive(t.Context(), x))
	var active bool
	has, err := x.Table("slithub_scim_mapping").Cols("prior_is_active").Where("local_id = ?", 7).Get(&active)
	require.NoError(t, err)
	require.True(t, has)
	assert.True(t, active)
}
