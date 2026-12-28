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

func TestV9GroupDeletion(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	_, err = x.Insert(&v9GroupDeletion{OrgID: 3, DeletedBy: 1, DeletedUnix: 1, DueUnix: 2})
	require.NoError(t, err)
	require.NoError(t, v9CreateGroupDeletion(t.Context(), x)) // second run changes nothing

	for _, table := range []string{"slithub_group_deletion", "slithub_group_deletion_repo"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}
	n, err := x.Count(new(v9GroupDeletion))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	_, err = x.Insert(&v9GroupDeletion{OrgID: 3, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2})
	assert.Error(t, err)
	_, err = x.Insert(&v9GroupDeletionRepo{RepoID: 5, OrgID: 3})
	require.NoError(t, err)
}
