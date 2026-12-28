// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo_test

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

func TestSearchRepositorySlithubCond(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	actor := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	// repository 2 is private to user2: the extra condition cannot widen what the actor sees
	repos, count, err := repo_model.SearchRepositoryByName(t.Context(), repo_model.SearchRepoOptions{
		ListOptions: db.ListOptions{Page: 1, PageSize: 10}, Actor: actor, Private: true,
		SlithubCond: builder.In("`repository`.id", 1, 2),
	})
	require.NoError(t, err)
	assert.EqualValues(t, 1, count)
	require.Len(t, repos, 1)
	assert.EqualValues(t, 1, repos[0].ID)
}

func TestSearchRepositoryRelevance(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for id, row := range map[int64]struct {
		name    string
		updated int64
	}{1: {"zz-relv", 40}, 2: {"relv-old", 10}, 3: {"relv-new", 20}, 4: {"relv", 5}} {
		_, err := db.GetEngine(t.Context()).Exec("UPDATE repository SET lower_name = ?, updated_unix = ?, is_private = ? WHERE id = ?", row.name, timeutil.TimeStamp(row.updated), false, id)
		require.NoError(t, err)
	}
	search := func(keyword string) []int64 {
		repos, _, err := repo_model.SearchRepositoryByName(t.Context(), repo_model.SearchRepoOptions{
			ListOptions: db.ListOptions{Page: 1, PageSize: 10}, Keyword: keyword, Private: true,
			OrderBy: repo_model.OrderByMap["desc"]["updated"], SlithubRelevance: true,
		})
		require.NoError(t, err)
		res := []int64{}
		for _, r := range repos {
			res = append(res, r.ID)
		}
		return res
	}
	assert.Equal(t, []int64{4, 3, 2, 1}, search("relv"))
	// a LIKE wildcard in the keyword changes only the order, never the rows
	assert.ElementsMatch(t, []int64{}, search("re%v-nothing"))
}
