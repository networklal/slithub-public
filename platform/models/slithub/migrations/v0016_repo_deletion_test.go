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

func TestV16RepoDeletion(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v16CreateRepoDeletion(t.Context(), x))

	ok, err := x.IsTableExist("slithub_repo_deletion")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v16RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 3, DueUnix: 4})
	require.NoError(t, err)
	_, err = x.Insert(&v16RepoDeletion{RepoID: 1, DeletedBy: 5, DeletedUnix: 6, DueUnix: 7})
	assert.Error(t, err)
}
