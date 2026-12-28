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
	"xorm.io/xorm/schemas"
)

// Frozen copy of the commit_status columns the migration touches, as upstream created them (VARCHAR(7)).
type v46CommitStatus struct {
	ID    int64  `xorm:"pk autoincr"`
	State string `xorm:"VARCHAR(7) NOT NULL"`
}

func (v46CommitStatus) TableName() string { return "commit_status" }

// TestV46CommitStatusState runs on SQLite, or on PostgreSQL when SLITHUB_TEST_PGSQL_HOST is set (the engine that
// enforces the width).
func TestV46CommitStatusState(t *testing.T) {
	driver, conn, err := testdb.ConnStr(filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	x, err := xorm.NewEngine(driver, conn)
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v46CommitStatusState(t.Context(), x), "a fresh database has no commit_status table yet")
	require.NoError(t, x.Sync(new(v46CommitStatus)))
	_, err = x.Insert(&v46CommitStatus{State: "success"})
	require.NoError(t, err)

	if x.Dialect().URI().DBType != schemas.SQLITE {
		_, err = x.Insert(&v46CommitStatus{State: "action_required"})
		require.Error(t, err, "the engine enforces the width before the migration")
	}

	require.NoError(t, v46CommitStatusState(t.Context(), x))
	require.NoError(t, v46CommitStatusState(t.Context(), x)) // safe to run twice

	for _, s := range []string{"action_required", "timed_out", "cancelled", "in_progress"} {
		_, err = x.Insert(&v46CommitStatus{State: s})
		require.NoError(t, err, s)
	}
	n, err := x.Count(new(v46CommitStatus))
	require.NoError(t, err)
	assert.EqualValues(t, 5, n)
	var first v46CommitStatus
	has, err := x.ID(1).Get(&first)
	require.NoError(t, err)
	assert.True(t, has)
	assert.Equal(t, "success", first.State, "a row written before the migration is kept")
}
