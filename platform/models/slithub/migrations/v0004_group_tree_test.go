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

func TestV4CreateGroupTree(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "g.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))

	for _, table := range []string{"slithub_group_tree", "slithub_group_path_redirect"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}

	_, err = x.Insert(&v4GroupTree{OrgID: 10, ParentID: 1, Segment: "A", LowerSegment: "a", Depth: 2})
	require.NoError(t, err)
	_, err = x.Insert(&v4GroupTree{OrgID: 11, ParentID: 1, Segment: "a", LowerSegment: "a", Depth: 2})
	assert.Error(t, err)

	_, err = x.Insert(&v4GroupPathRedirect{LowerOldPath: "g1/old", OrgID: 10})
	require.NoError(t, err)
	_, err = x.Insert(&v4GroupPathRedirect{LowerOldPath: "g1/old", OrgID: 11})
	assert.Error(t, err)
}
