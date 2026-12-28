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

func TestV60CreateBranchRule(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v60CreateBranchRule(t.Context(), x))
	require.NoError(t, v60CreateBranchRule(t.Context(), x)) // safe to run twice

	for _, table := range []string{"slithub_default_branch_rule", "slithub_branch_rule_actor"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
		n, err := x.Table(table).Count()
		require.NoError(t, err)
		assert.Zero(t, n, "no backfill")
	}
	_, err = x.Insert(&v60DefaultBranchRule{RepoID: 1, RuleID: 2})
	require.NoError(t, err)
	_, err = x.Insert(&v60DefaultBranchRule{RepoID: 3, RuleID: 2})
	assert.Error(t, err, "one marker per rule")
	row := v60BranchRuleActor{RuleID: 2, RepoID: 1, List: "push", Kind: "role", Value: "owner"}
	_, err = x.Insert(&row)
	require.NoError(t, err)
	row.ID = 0
	_, err = x.Insert(&row)
	assert.Error(t, err, "one row per rule, list, kind and value")
}
