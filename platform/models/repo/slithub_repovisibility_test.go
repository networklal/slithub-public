// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo_test // slithub: BR-REPO-01-029

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/repovisibility"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder"
)

// slithubInternal marks the repositories internal for the test.
func slithubInternal(t *testing.T, ids ...int64) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, id := range ids {
		require.NoError(t, repovisibility.SetInternal(t.Context(), id, true))
		t.Cleanup(func() { require.NoError(t, repovisibility.SetInternal(context.WithoutCancel(t.Context()), id, false)) })
	}
}

func slithubIDs(t *testing.T, cond builder.Cond) []int64 {
	ids, err := repo_model.SearchRepositoryIDsByCondition(t.Context(), cond)
	require.NoError(t, err)
	return ids
}

func TestAccessibleRepositoryConditionInternal(t *testing.T) {
	slithubInternal(t, 1, 32)
	restricted := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 29})
	employee := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	can := func(u *user_model.User) []int64 {
		return slithubIDs(t, repo_model.AccessibleRepositoryCondition(u, unit.TypeInvalid))
	}

	assert.NotContains(t, can(nil), int64(1))
	assert.NotContains(t, can(restricted), int64(1))
	assert.Contains(t, can(employee), int64(1))
	assert.NotContains(t, can(restricted), int64(32))

	// a restricted member of a team keeps the grant (A-357 N3)
	team := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 7})
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUser{OrgID: team.OrgID, TeamID: team.ID, UID: 29}))
	assert.Contains(t, can(restricted), int64(32))
}

// every repository is in exactly one of the two conditions, the internal one in the second (hooks 13, 14).
func TestPublicConditionsPartitionInternal(t *testing.T) {
	slithubInternal(t, 4)
	public := slithubIDs(t, repo_model.PublicRepoUnderPublicOwnerCond())
	rest := slithubIDs(t, repo_model.NotPublicRepoUnderPublicOwnerCond())
	all, err := db.GetEngine(t.Context()).Count(new(repo_model.Repository))
	require.NoError(t, err)
	assert.Equal(t, int(all), len(public)+len(rest))
	assert.Contains(t, public, int64(1), "public")
	for _, id := range []int64{4, 2, 38} { // internal, private, non-private of a limited owner
		assert.NotContains(t, public, id)
		assert.Contains(t, rest, id)
	}
}

func TestStarredWatchedInternal(t *testing.T) {
	slithubInternal(t, 4)
	ctx := t.Context()
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: 5, RepoID: 4}))
	require.NoError(t, db.Insert(ctx, &repo_model.Watch{UserID: 5, RepoID: 4, Mode: repo_model.WatchModeNormal}))
	for _, include := range []bool{false, true} {
		starred, err := repo_model.GetStarredRepos(ctx, &repo_model.StarredReposOptions{StarrerID: user.ID, Actor: user, IncludePrivate: include, ListOptions: db.ListOptionsAll})
		require.NoError(t, err)
		watched, _, err := repo_model.GetWatchedRepos(ctx, &repo_model.WatchedReposOptions{WatcherID: user.ID, Actor: user, IncludePrivate: include, ListOptions: db.ListOptionsAll})
		require.NoError(t, err)
		has := func(repos []*repo_model.Repository) bool {
			for _, r := range repos {
				if r.ID == 4 {
					return true
				}
			}
			return false
		}
		assert.Equal(t, include, has(starred), "starred, include private %v", include)
		assert.Equal(t, include, has(watched), "watched, include private %v", include)
	}
}

func TestTeamRepoPublicOnlyInternal(t *testing.T) {
	slithubInternal(t, 32)
	opts := &repo_model.SearchTeamRepoOptions{TeamID: 7}
	all, err := repo_model.GetTeamRepositories(t.Context(), opts)
	require.NoError(t, err)
	opts.PublicOnly = true
	public, err := repo_model.GetTeamRepositories(t.Context(), opts)
	require.NoError(t, err)
	ids := func(l repo_model.RepositoryList) (out []int64) {
		for _, r := range l {
			out = append(out, r.ID)
		}
		return out
	}
	assert.Contains(t, ids(all), int64(32))
	assert.NotContains(t, ids(public), int64(32))
	count, err := repo_model.CountTeamRepositories(t.Context(), opts)
	require.NoError(t, err)
	assert.EqualValues(t, len(public), count)
}

func TestGetUserRepositoriesExcludeInternal(t *testing.T) {
	slithubInternal(t, 1)
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	for _, exclude := range []bool{false, true} {
		repos, _, err := repo_model.GetUserRepositories(t.Context(), repo_model.SearchRepoOptions{Actor: owner, Private: true, SlithubExcludeInternal: exclude, ListOptions: db.ListOptionsAll})
		require.NoError(t, err)
		has := false
		for _, r := range repos {
			has = has || r.ID == 1
		}
		assert.Equal(t, !exclude, has)
	}
}
