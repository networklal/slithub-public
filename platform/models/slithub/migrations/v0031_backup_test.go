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

func TestV31BackupRun(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v31CreateBackupRun(t.Context(), x))
	require.NoError(t, v31CreateBackupRun(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_backup_run")
	require.NoError(t, err)
	assert.True(t, ok)
	slot := int64(1)
	_, err = x.Insert(&v31BackupRun{Trigger: "console", Status: "running", RunningSlot: &slot, StartedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v31BackupRun{Trigger: "api", Status: "running", RunningSlot: &slot, StartedUnix: 2})
	assert.Error(t, err) // one running row (D3)
	_, err = x.Insert(&v31BackupRun{Trigger: "api", Status: "skipped", StartedUnix: 2})
	require.NoError(t, err)
	_, err = x.Insert(&v31BackupRun{Trigger: "api", Status: "skipped", StartedUnix: 3})
	require.NoError(t, err) // NULL slots do not collide
}
