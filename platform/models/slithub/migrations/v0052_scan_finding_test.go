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

func TestV52CreateScanFinding(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v52CreateScanFinding(t.Context(), x))
	require.NoError(t, v52CreateScanFinding(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_scan_finding")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v52ScanFinding{RepoID: 1, CommitSHA: "a", Tool: "t", RuleID: "r", Level: "note", Path: "p"})
	require.NoError(t, err)
}
