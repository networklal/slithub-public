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

func TestV39CreateRecovery(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v39CreateRecovery(t.Context(), x))
	require.NoError(t, v39CreateRecovery(t.Context(), x)) // safe to run twice

	for _, tb := range []string{"slithub_recovery_setup", "slithub_recovery_code"} {
		ok, err := x.IsTableExist(tb)
		require.NoError(t, err)
		assert.True(t, ok, tb)
	}
	_, err = x.Insert(&v39RecoverySetup{Shortcode: "acme", UserID: 2})
	require.NoError(t, err)
	_, err = x.Insert(&v39RecoveryCode{UserID: 2, Hash: "h", Salt: "s", Algo: "pbkdf2"})
	require.NoError(t, err)
}
