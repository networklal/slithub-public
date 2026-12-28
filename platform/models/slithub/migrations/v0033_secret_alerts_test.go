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

func TestV33CreateSecretAlerts(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v33CreateSecretAlerts(t.Context(), x))
	require.NoError(t, v33CreateSecretAlerts(t.Context(), x)) // safe to run twice

	for _, tbl := range []string{"slithub_secret_alert", "slithub_security_setting"} {
		ok, err := x.IsTableExist(tbl)
		require.NoError(t, err)
		assert.True(t, ok, tbl)
	}
	_, err = x.Insert(&v33SecretAlert{RepoID: 1, State: "open", Kind: "manual", Title: "t"})
	require.NoError(t, err)
	_, err = x.Insert(&v33SecuritySetting{RepoID: 1, SecretScanning: true})
	require.NoError(t, err)
	_, err = x.Insert(&v33SecuritySetting{RepoID: 1})
	assert.Error(t, err) // one row per repository
}
