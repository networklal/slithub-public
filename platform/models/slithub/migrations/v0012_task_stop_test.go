// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
)

func TestV12CreateTaskStop(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v12CreateTaskStop(t.Context(), x))

	ok, err := x.IsTableExist("slithub_task_stop")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v12TaskStop{JobID: 1, TaskID: 2, Rule: "actions.job_timeout_minutes", CreatedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v12TaskStop{JobID: 1, Rule: "x", CreatedUnix: 2})
	assert.Error(t, err)
}
