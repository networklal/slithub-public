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

func TestV18CreateAuditExport(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v18CreateAuditExport(t.Context(), x))

	ok, err := x.IsTableExist("slithub_audit_export")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v18AuditExport{RequesterID: 1, View: "user", ScopeID: 1, Filter: "{}", Format: "csv", Status: "queued", CreatedUnix: 1})
	require.NoError(t, err)
}
