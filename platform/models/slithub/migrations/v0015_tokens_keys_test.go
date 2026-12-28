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

func TestV15TokenTables(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v15CreateTokenTables(t.Context(), x))

	for _, tbl := range []string{"slithub_token_record", "slithub_token_use", "slithub_service_account"} {
		ok, err := x.IsTableExist(tbl)
		require.NoError(t, err)
		assert.True(t, ok, tbl)
	}
	_, err = x.Insert(&v15TokenUse{TokenID: 1, IP: "192.0.2.1", UsedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v15TokenUse{TokenID: 1, IP: "192.0.2.1", UsedUnix: 2})
	assert.Error(t, err)
	_, err = x.Insert(&v15TokenRecord{TokenID: 7, Description: "d"})
	require.NoError(t, err)
	_, err = x.Insert(&v15TokenRecord{TokenID: 7})
	assert.Error(t, err)
	_, err = x.Insert(&v15ServiceAccount{UserID: 3, Level: "instance", CreatedBy: 1, CreatedUnix: 1})
	require.NoError(t, err)
}
