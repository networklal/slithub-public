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

func TestV38CreateGroupTransfer(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v38CreateGroupTransfer(t.Context(), x))
	require.NoError(t, v38CreateGroupTransfer(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_group_transfer")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v38GroupTransfer{OrgID: 3, DoerID: 2, NewName: "a", OldPath: "a", NewPath: "p/a", Status: "queued"})
	require.NoError(t, err)
}
