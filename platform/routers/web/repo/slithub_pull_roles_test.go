// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-01-021

import (
	"testing"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSlithubPullRoles(t *testing.T) {
	unittest.PrepareTestEnv(t)
	owned := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 19}) // repo 58, posted by its owner
	require.NoError(t, owned.LoadPoster(t.Context()))
	ghost := &issues_model.Issue{ID: 999, RepoID: owned.RepoID, IsPull: true, Poster: user_model.NewGhostUser()}

	ctx, _ := contexttest.MockContext(t, "user2/repo/pulls")
	contexttest.LoadRepo(t, ctx, owned.RepoID)

	roles, err := slithubPullRoles(ctx, issues_model.IssueList{owned, ghost})
	require.NoError(t, err)
	assert.Equal(t, map[int64]issues_model.RoleInRepo{owned.ID: issues_model.RoleRepoOwner}, roles)
}
