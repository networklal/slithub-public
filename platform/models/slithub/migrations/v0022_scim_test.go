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

func TestV22CreateSCIM(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v22CreateSCIM(t.Context(), x))

	ok, err := x.IsTableExist("slithub_scim_mapping")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v22SCIMMapping{Kind: "user", LocalID: 7, ExternalID: "e1", CreatedUnix: 1, UpdatedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v22SCIMMapping{Kind: "group", LocalID: 7, CreatedUnix: 1, UpdatedUnix: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v22SCIMMapping{Kind: "user", LocalID: 7, CreatedUnix: 2, UpdatedUnix: 2})
	assert.Error(t, err, "unique (kind, local_id)")
}
