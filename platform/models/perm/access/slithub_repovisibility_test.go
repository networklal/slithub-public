// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package access_test // slithub: BR-REPO-01-029

import (
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/repovisibility"
	slithub_role "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInternalRepoPermission(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, false)()
	ctx := t.Context()
	// repo1 is a public repository of user2, repo32 one of the organisation org3, repo4 a public control
	for _, id := range []int64{1, 32} {
		require.NoError(t, repovisibility.SetInternal(ctx, id, true))
		defer func() { require.NoError(t, repovisibility.DeleteRepoRows(ctx, id)) }()
	}
	// the code unit of repo1 is open to anonymous and every signed-in user: an internal repository gives neither
	_, err := db.GetEngine(ctx).Where("repo_id = ? AND type = ?", 1, unit.TypeCode).Cols("anonymous_access_mode", "everyone_access_mode").
		Update(&repo_model.RepoUnit{AnonymousAccessMode: perm_model.AccessModeRead, EveryoneAccessMode: perm_model.AccessModeRead})
	require.NoError(t, err)

	restricted := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 29})
	require.True(t, restricted.IsRestricted)
	employee := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	read := func(repoID int64, u *user_model.User) bool {
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
		p, err := access_model.GetIndividualUserRepoPermission(ctx, repo, u)
		require.NoError(t, err)
		return p.CanRead(unit.TypeCode)
	}

	assert.False(t, read(1, nil), "anonymous")
	assert.False(t, read(1, restricted), "restricted")
	assert.False(t, read(1, user_model.NewActionsUser()), "the Actions bot on another internal repository (A-357 B1)")
	assert.True(t, read(1, employee), "employee")
	assert.True(t, read(4, nil), "public control")

	// a Guest role reads issues, not code: the public floor of the code unit stays gone under the role
	_, err = slithub_role.SetAssignment(ctx, &slithub_role.Assignment{TargetType: slithub_role.ScopeRepo, TargetID: 1,
		PrincipalType: slithub_role.PrincipalUser, PrincipalID: 29, RoleKey: slithub_role.KeyGuest, CreatedBy: 1})
	require.NoError(t, err)
	p, err := access_model.GetIndividualUserRepoPermission(ctx, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}), restricted)
	require.NoError(t, err)
	assert.True(t, p.CanRead(unit.TypeIssues), "guest reads issues")
	assert.False(t, p.CanRead(unit.TypeCode), "guest reads no code")

	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: 1, UserID: 29, Mode: perm_model.AccessModeRead}))
	require.NoError(t, access_model.RecalculateUserAccess(ctx, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}), 29))
	assert.True(t, read(1, restricted), "restricted collaborator")
	// added while public, then internal
	require.NoError(t, repovisibility.SetInternal(ctx, 1, false))
	require.NoError(t, access_model.RecalculateUserAccess(ctx, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}), 29))
	require.NoError(t, repovisibility.SetInternal(ctx, 1, true))
	assert.True(t, read(1, restricted), "restricted collaborator added while public")

	assert.False(t, read(32, restricted), "restricted, no grant in the organisation")
	team := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 7})
	require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: team.OrgID, TeamID: team.ID, UID: 29}))
	assert.True(t, read(32, restricted), "restricted member of a team with the repository")
}

// the Actions job token keeps its read of the run's own repository when that is internal (A-357 B1).
func TestInternalRepoActionsOwnRepo(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	task := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionTask{ID: 47})
	require.NoError(t, repovisibility.SetInternal(ctx, task.RepoID, true))
	defer func() { require.NoError(t, repovisibility.DeleteRepoRows(ctx, task.RepoID)) }()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: task.RepoID})
	p, err := access_model.GetActionsUserRepoPermission(ctx, repo, user_model.NewActionsUser(), task.ID)
	require.NoError(t, err)
	assert.True(t, p.CanRead(unit.TypeCode))
}
