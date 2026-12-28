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

func TestV23ResourceTokens(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v23CreateResourceTokens(t.Context(), x))

	for _, name := range []string{"slithub_token_restriction", "slithub_token_restriction_repo", "slithub_resource_token"} {
		ok, err := x.IsTableExist(name)
		require.NoError(t, err)
		assert.True(t, ok, name)
	}
	_, err = x.Insert(&v23TokenRestrictionRepo{TokenID: 1, RepoID: 2})
	require.NoError(t, err)
	_, err = x.Insert(&v23TokenRestrictionRepo{TokenID: 1, RepoID: 2})
	assert.Error(t, err, "unique (token_id, repo_id)")
	_, err = x.Insert(&v23ResourceToken{UserID: 5, Kind: "project", Role: "reporter", RepoID: 3, CreatedBy: 1, CreatedUnix: 1})
	require.NoError(t, err)
}
