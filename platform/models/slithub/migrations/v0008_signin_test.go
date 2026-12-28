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

func TestV8CreateSignin(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v8CreateSignin(t.Context(), x))

	for _, table := range []string{"slithub_session", "slithub_signin_lock", "slithub_twofactor_grace"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}
	_, err = x.Insert(&v8Session{UserID: 1, RememberTokenID: "abc", IP: "127.0.0.1", UserAgent: "test"})
	require.NoError(t, err)
	_, err = x.Insert(&v8SigninLock{UserID: 1, Failures: 2})
	require.NoError(t, err)
	_, err = x.Insert(&v8TwofactorGrace{UserID: 1, StartedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v8TwofactorGrace{UserID: 1, StartedUnix: 2})
	assert.Error(t, err)
}
