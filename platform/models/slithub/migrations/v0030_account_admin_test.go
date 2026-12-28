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

func TestV30AccountAdmin(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v30CreateAccountAdmin(t.Context(), x))
	require.NoError(t, v30CreateAccountAdmin(t.Context(), x)) // safe to run twice

	for _, tbl := range []string{"slithub_block_message", "slithub_admin_mode", "slithub_admin_session"} {
		ok, err := x.IsTableExist(tbl)
		require.NoError(t, err)
		assert.True(t, ok, tbl)
	}
	_, err = x.Insert(&v30BlockMessage{UserID: 1, Message: "m"})
	require.NoError(t, err)
	_, err = x.Insert(&v30BlockMessage{UserID: 1, Message: "n"})
	assert.Error(t, err)
	_, err = x.Insert(&v30AdminMode{UserID: 1, Enabled: true})
	require.NoError(t, err)
	_, err = x.Insert(&v30AdminSession{UserID: 1, SessionID: 5, StartedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v30AdminSession{UserID: 2, SessionID: 5, StartedUnix: 1})
	assert.Error(t, err) // one administrator session per web session
}
