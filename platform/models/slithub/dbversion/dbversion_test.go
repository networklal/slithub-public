// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package dbversion

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// version is a frozen copy of the upstream migration version table.
type version struct {
	ID      int64 `xorm:"pk autoincr"`
	Version int64
}

func TestCheck(t *testing.T) {
	require.NoError(t, Check(t.Context())) // the real minimum
	defer test.MockVariableValue(&minimum, 990000)()
	if !setting.Database.Type.IsPostgreSQL() {
		require.NoError(t, Check(t.Context()), "only PostgreSQL is checked")
		return
	}
	defer test.MockVariableValue(&setting.StartupProblems, nil)()

	x := db.GetEngine(t.Context())
	exists, err := x.IsTableExist("version")
	require.NoError(t, err)
	require.False(t, exists, "the test database has no version table, so the test may drop it again")
	assert.ErrorContains(t, Check(t.Context()), "is below the supported minimum 99; use version 99 or later", "nothing is installed")

	require.NoError(t, x.Sync(new(version)))
	defer func() {
		_, err := x.Exec("DROP TABLE version")
		assert.NoError(t, err)
	}()
	_, err = x.Insert(&version{ID: 1, Version: 1})
	require.NoError(t, err)

	defer test.MockVariableValue(&setting.InstallLock, false)()
	assert.Error(t, Check(t.Context()), "a version is stored but the installation is not locked")
	assert.Empty(t, setting.StartupProblems)
	setting.InstallLock = true
	require.NoError(t, Check(t.Context()), "an installed instance starts")
	assert.Len(t, setting.StartupProblems, 1)
}
