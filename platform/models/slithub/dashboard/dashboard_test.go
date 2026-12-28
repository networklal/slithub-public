// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package dashboard

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

const uid = int64(9999)

func ids(t *testing.T, cond builder.Cond) []int64 {
	res := []int64{}
	require.NoError(t, db.GetEngine(t.Context()).Table("repository").Where(cond).Cols("id").Asc("id").Find(&res))
	return res
}

// prepare gives uid repository 1 as its own, and access mode 4, 3, 2, 1 on repositories 2, 3, 4, 5.
func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Exec("UPDATE repository SET owner_id = ? WHERE id = 1", uid)
	require.NoError(t, err)
	for repoID, mode := range map[int64]perm.AccessMode{2: perm.AccessModeOwner, 3: perm.AccessModeAdmin, 4: perm.AccessModeWrite, 5: perm.AccessModeRead} {
		require.NoError(t, db.Insert(t.Context(), &access_model.Access{UserID: uid, RepoID: repoID, Mode: mode}))
	}
}

func TestRoleCond(t *testing.T) {
	prepare(t)
	for role, want := range map[string][]int64{"owner": {1, 2}, "admin": {3}, "write": {4}, "read": {5}} {
		c, ok := RoleCond(uid, role)
		require.True(t, ok, role)
		assert.Equal(t, want, ids(t, c), role)
	}
	_, ok := RoleCond(uid, "superuser")
	assert.False(t, ok)
}

func TestAdminCond(t *testing.T) {
	prepare(t)
	assert.Equal(t, []int64{1, 2, 3}, ids(t, AdminCond(uid)))
}

func TestContributedCond(t *testing.T) {
	prepare(t)
	for i, issue := range []issues_model.Issue{{RepoID: 1, PosterID: uid}, {RepoID: 2, PosterID: uid}, {RepoID: 3, PosterID: 2}} {
		issue.Index = int64(1000 + i)
		require.NoError(t, db.Insert(t.Context(), &issue))
	}
	assert.Equal(t, []int64{2}, ids(t, ContributedCond(uid)), "own repository and another poster do not count")
}

func TestLanguages(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(repo_model.LanguageStat))
	require.NoError(t, err)
	for _, s := range []repo_model.LanguageStat{
		{RepoID: 1, Language: "Python", IsPrimary: true},
		{RepoID: 1, Language: "Shell"},
		{RepoID: 2, Language: "Go", IsPrimary: true},
		{RepoID: 3, Language: "Rust", IsPrimary: true},
	} {
		require.NoError(t, db.Insert(t.Context(), &s))
	}
	langs, err := Languages(t.Context(), builder.In("`repository`.id", 1, 2))
	require.NoError(t, err)
	assert.Equal(t, []string{"Go", "Python"}, langs)
}
