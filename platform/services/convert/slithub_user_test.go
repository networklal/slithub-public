// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package convert

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestToUserStarredReposSkipsPending (N3): starred_repos_count of the API user object follows the listed (non-pending)
// stars, not the stored num_stars.
func TestToUserStarredReposSkipsPending(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: 5, RepoID: 1}))
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: 5, RepoID: 4}))
	_, err := db.GetEngine(ctx).ID(5).Cols("num_stars").Update(&user_model.User{NumStars: 2})
	require.NoError(t, err)
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	user5 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.Equal(t, 2, user5.NumStars)

	assert.Equal(t, 1, toUser(ctx, user5, true, true).StarredRepos)
}
