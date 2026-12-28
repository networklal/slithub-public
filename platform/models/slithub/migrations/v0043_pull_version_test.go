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

func TestV43CreatePullVersion(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v43CreatePullVersion(t.Context(), x))
	require.NoError(t, v43CreatePullVersion(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_pull_version")
	require.NoError(t, err)
	assert.True(t, ok)
	tables, err := x.DBMetas()
	require.NoError(t, err)
	var indexes int
	for _, tb := range tables {
		if tb.Name == "slithub_pull_version" {
			indexes = len(tb.Indexes)
		}
	}
	assert.Equal(t, 3, indexes, "repo_id, unique (pull_id, version) and (pull_id, head_sha)")
	_, err = x.Insert(&v43PullVersion{PullID: 1, Version: 1, HeadSHA: "a", MergeBaseSHA: "b"})
	require.NoError(t, err)
	_, err = x.Insert(&v43PullVersion{PullID: 1, Version: 1, HeadSHA: "c", MergeBaseSHA: "d"})
	assert.Error(t, err, "unique (pull_id, version)")
}
