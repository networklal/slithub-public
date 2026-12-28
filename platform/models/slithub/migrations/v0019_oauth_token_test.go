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

func TestV19CreateOAuthTokens(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v19CreateOAuthTokens(t.Context(), x))

	for _, name := range []string{"slithub_oauth_token", "slithub_oauth_app_scope"} {
		ok, err := x.IsTableExist(name)
		require.NoError(t, err)
		assert.True(t, ok, name)
	}
	tok := &v19OAuthToken{GrantID: 1, UserID: 2, AppID: 3, Scope: "read:user", CreatedUnix: 4, ExpiresUnix: 5}
	_, err = x.Insert(tok)
	require.NoError(t, err)
	assert.Positive(t, tok.ID)
	_, err = x.Insert(&v19OAuthAppScope{AppID: 3, Scopes: "read:user", UpdatedBy: 2, UpdatedUnix: 4})
	require.NoError(t, err)
	_, err = x.Insert(&v19OAuthAppScope{AppID: 3, Scopes: "read:user", UpdatedBy: 2, UpdatedUnix: 4})
	assert.Error(t, err)
}
