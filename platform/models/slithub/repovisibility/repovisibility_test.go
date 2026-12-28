// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repovisibility_test

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/repovisibility"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func org(v structs.VisibleType) *user_model.User {
	return &user_model.User{ID: 3, Name: "o", Type: user_model.UserTypeOrganization, Visibility: v}
}

func TestEffective(t *testing.T) {
	const pub, lim, priv = structs.VisibleTypePublic, structs.VisibleTypeLimited, structs.VisibleTypePrivate
	for _, c := range []struct {
		private, row bool
		owner        structs.VisibleType
		want         repovisibility.Level
	}{
		{true, false, pub, repovisibility.Private},
		{true, true, pub, repovisibility.Private},
		{false, true, pub, repovisibility.Internal},
		{false, false, pub, repovisibility.Public},
		{false, false, lim, repovisibility.Internal},
		{false, true, lim, repovisibility.Internal},
		{false, false, priv, repovisibility.Private},
		{false, true, priv, repovisibility.Private},
		{true, false, lim, repovisibility.Private},
	} {
		assert.Equal(t, c.want, repovisibility.Effective(c.private, c.row, c.owner), "%+v", c)
	}
}

func TestCeiling(t *testing.T) {
	assert.Equal(t, repovisibility.Public, repovisibility.Ceiling(structs.VisibleTypePublic))
	assert.Equal(t, repovisibility.Internal, repovisibility.Ceiling(structs.VisibleTypeLimited))
	assert.Equal(t, repovisibility.Private, repovisibility.Ceiling(structs.VisibleTypePrivate))
}

func TestCheckNew(t *testing.T) {
	err := repovisibility.CheckNew(org(structs.VisibleTypePrivate), false, false)
	require.EqualError(t, err, "visibility: rule group_ceiling: o is private, so its repositories cannot be public")
	assert.NoError(t, repovisibility.CheckNew(org(structs.VisibleTypePrivate), true, false), "private")
	assert.NoError(t, repovisibility.CheckNew(org(structs.VisibleTypePrivate), false, true), "a fork follows the fork rule")
	assert.NoError(t, repovisibility.CheckNew(org(structs.VisibleTypeLimited), false, false), "internal fits a limited group")
	assert.NoError(t, repovisibility.CheckNew(&user_model.User{ID: 2, Visibility: structs.VisibleTypePrivate}, false, false), "personal namespace")
}

func TestRecordNew(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer func() { require.NoError(t, repovisibility.DeleteRepoRows(t.Context(), 1)) }()
	record := func(owner structs.VisibleType, private, fork bool) bool {
		require.NoError(t, repovisibility.DeleteRepoRows(t.Context(), 1))
		require.NoError(t, repovisibility.RecordNew(t.Context(), org(owner), 1, private, fork))
		has, err := repovisibility.Stored(t.Context(), 1)
		require.NoError(t, err)
		return has
	}
	assert.True(t, record(structs.VisibleTypeLimited, false, false))
	assert.False(t, record(structs.VisibleTypePublic, false, false))
	assert.False(t, record(structs.VisibleTypeLimited, true, false))
	assert.False(t, record(structs.VisibleTypeLimited, false, true))
}

func TestListExclusion(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, repovisibility.SetInternal(t.Context(), 1, true))
	require.NoError(t, repovisibility.SetInternal(t.Context(), 1, true), "a second write keeps one row")
	defer func() { require.NoError(t, repovisibility.DeleteRepoRows(t.Context(), 1)) }()

	var ids []int64
	require.NoError(t, db.GetEngine(t.Context()).Table("repository").Cols("id").Where(repovisibility.ListExclusion()).Find(&ids))
	all, err := db.GetEngine(t.Context()).Count(new(repo_model.Repository))
	require.NoError(t, err)
	assert.Len(t, ids, int(all)-1)
	assert.NotContains(t, ids, int64(1))
}
