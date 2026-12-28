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

func TestV13Observability(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v14CreateObservability(t.Context(), x))

	for _, name := range []string{"slithub_alert", "slithub_obs_cursor"} {
		ok, err := x.IsTableExist(name)
		require.NoError(t, err)
		assert.True(t, ok, name)
	}
	_, err = x.Insert(&v14ObsCursor{Name: "heartbeat", Seq: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v14ObsCursor{Name: "heartbeat", Seq: 2})
	assert.Error(t, err)
	_, err = x.Insert(&v14Alert{Rule: "disk_low", State: "firing", Threshold: 1})
	require.NoError(t, err)
}
