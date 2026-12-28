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

func TestV37CreateDeployToken(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v37CreateDeployToken(t.Context(), x))
	require.NoError(t, v37CreateDeployToken(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_deploy_token")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v37DeployToken{KeyID: 1, OwnerID: 3, Username: "ci"})
	require.NoError(t, err)
	_, err = x.Insert(&v37DeployToken{KeyID: 1})
	assert.Error(t, err) // one side row per deploy key
}
