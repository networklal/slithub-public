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

func TestV57CreateMergeQueue(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v57CreateMergeQueue(t.Context(), x))
	require.NoError(t, v57CreateMergeQueue(t.Context(), x)) // safe to run twice

	for _, table := range []string{"slithub_merge_queue_branch", "slithub_merge_queue_entry"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}
	_, err = x.Insert(&v57MergeQueueBranch{RepoID: 1, BranchName: "main"})
	require.NoError(t, err)
	_, err = x.Insert(&v57MergeQueueBranch{RepoID: 1, BranchName: "main"})
	assert.Error(t, err)
}
