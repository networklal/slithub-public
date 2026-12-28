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

func TestV44CreateMergeOverride(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v44CreateMergeOverride(t.Context(), x))
	require.NoError(t, v44CreateMergeOverride(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_merge_override")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v44MergeOverride{IssueID: 1, RepoID: 1, DoerID: 1, Reasons: "approvals"})
	require.NoError(t, err)
	_, err = x.Insert(&v44MergeOverride{IssueID: 1, RepoID: 1, DoerID: 2, Reasons: "approvals"})
	assert.Error(t, err, "unique issue_id")
}
