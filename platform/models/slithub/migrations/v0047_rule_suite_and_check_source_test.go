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

func TestV47CreateRuleSuiteAndCheckSource(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v47CreateRuleSuiteAndCheckSource(t.Context(), x))
	require.NoError(t, v47CreateRuleSuiteAndCheckSource(t.Context(), x)) // safe to run twice

	for _, table := range []string{"slithub_status_check_source", "slithub_rule_suite"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}
	_, err = x.Insert(&v47StatusCheckSource{RepoID: 1, RuleID: 1, Context: "ci/a", SourceUserID: -2})
	require.NoError(t, err)
	_, err = x.Insert(&v47StatusCheckSource{RepoID: 1, RuleID: 1, Context: "ci/a", SourceUserID: 3})
	assert.Error(t, err, "unique rule_id and context")
	_, err = x.Insert(&v47RuleSuite{RepoID: 1, RuleKind: "branch", RuleName: "main", Ref: "refs/heads/main", Result: "pass"})
	require.NoError(t, err)
}
