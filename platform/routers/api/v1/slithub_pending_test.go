// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package v1

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRepoAssignmentPendingUnderSubURLPrefix (N2): the router has already removed the sub-URL, so repoAssignment must not
// trim it again; with AppSubURL /api a pending repository under /api/v1/repos/... stays reachable for its owner.
func TestRepoAssignmentPendingUnderSubURLPrefix(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.AppSubURL, "/api")()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: repo.OwnerID})
	require.NoError(t, db.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: repo.ID, DeletedBy: owner.ID, DeletedUnix: 1, DueUnix: 2}))

	ctx, _ := contexttest.MockAPIContext(t, "GET /api/v1/repos/"+owner.Name+"/"+repo.Name)
	ctx.Doer, ctx.IsSigned = owner, true
	ctx.SetPathParam("username", owner.Name)
	ctx.SetPathParam("reponame", repo.Name)
	repoAssignment()(ctx)

	assert.Equal(t, true, ctx.Data["SlithubPendingDeletion"])
	require.NotNil(t, ctx.Repo.Repository)
	assert.Equal(t, repo.ID, ctx.Repo.Repository.ID)
}
