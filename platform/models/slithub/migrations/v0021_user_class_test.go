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

func TestV21CreateUserClass(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v21CreateUserClass(t.Context(), x))

	ok, err := x.IsTableExist("slithub_user_class")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v21UserClass{UserID: 1, Class: "auditor", UpdatedUnix: 2})
	require.NoError(t, err)
	_, err = x.Insert(&v21UserClass{UserID: 1, Class: "auditor", UpdatedUnix: 3})
	assert.Error(t, err)
}
