// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org_test

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/routers/web/org"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTeamRepositoriesHidePending (BR-REPO-01-027): the team repository page leaves out a repository pending
// deletion and keeps a live one; it pins the SlithubHidePending flag of the caller.
func TestTeamRepositoriesHidePending(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	team := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 1}) // Owners of org3
	for _, id := range []int64{3, 5} {
		if !organization.HasTeamRepo(ctx, 3, team.ID, id) {
			require.NoError(t, db.Insert(ctx, &organization.TeamRepo{OrgID: 3, TeamID: team.ID, RepoID: id}))
		}
	}
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))

	c, _ := contexttest.MockContext(t, "org3/teams/owners/repositories")
	contexttest.LoadUser(t, c, 2)
	c.ContextUser = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	c.Org = &context.Organization{Team: team}
	org.TeamRepositories(c)

	repos, ok := c.Data["TeamRepos"].(repo_model.RepositoryList)
	require.True(t, ok, "%T", c.Data["TeamRepos"])
	var ids []int64
	for _, r := range repos {
		ids = append(ids, r.ID)
	}
	assert.NotContains(t, ids, int64(3))
	assert.Contains(t, ids, int64(5))
}
