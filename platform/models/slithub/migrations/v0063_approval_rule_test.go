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

func TestV63CreateApprovalRule(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v63CreateApprovalRule(t.Context(), x))
	require.NoError(t, v63CreateApprovalRule(t.Context(), x)) // safe to run twice

	for _, table := range []string{"slithub_approval_rule", "slithub_approval_rule_approver"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
		n, err := x.Table(table).Count()
		require.NoError(t, err)
		assert.Zero(t, n, "no backfill")
	}
	_, err = x.Insert(&v63ApprovalRule{RepoID: 1, Name: "a", Branches: []string{}})
	require.NoError(t, err)
	_, err = x.Insert(&v63ApprovalRule{RepoID: 1, Name: "a", Branches: []string{}})
	assert.Error(t, err, "one rule per repository and name")
}
