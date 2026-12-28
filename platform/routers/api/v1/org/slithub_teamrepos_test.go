// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGetTeamReposHidePending (BR-REPO-01-027): the team repository list leaves out a repository pending deletion and
// keeps a live one; it pins the SlithubHidePending flag of the caller.
func TestGetTeamReposHidePending(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	team := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 1}) // Owners of org3
	for _, id := range []int64{3, 5} {
		if !organization.HasTeamRepo(ctx, 3, team.ID, id) {
			require.NoError(t, db.Insert(ctx, &organization.TeamRepo{OrgID: 3, TeamID: team.ID, RepoID: id}))
		}
	}
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))

	c, resp := contexttest.MockAPIContext(t, "teams/1/repos")
	contexttest.LoadUser(t, c, 2)
	c.Org = &context.APIOrganization{Team: team}
	GetTeamRepos(c)

	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	var repos []*api.Repository
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &repos))
	var ids []int64
	for _, r := range repos {
		ids = append(ids, r.ID)
	}
	assert.NotContains(t, ids, int64(3))
	assert.Contains(t, ids, int64(5))
}
