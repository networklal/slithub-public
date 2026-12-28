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

func TestV5CreateIdentityTables(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "i.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))

	for _, table := range []string{"slithub_token_expiry", "slithub_key_expiry", "slithub_pending_signup", "slithub_git_session", "slithub_deleted_bot_email"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}

	_, err = x.Insert(&v5DeletedBotEmail{LowerEmail: "bot@example.com", UserID: 1, DeletedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v5DeletedBotEmail{LowerEmail: "bot@example.com", UserID: 2, DeletedUnix: 2})
	assert.Error(t, err)
}
