// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org // slithub: BR-IAM-04-005

import (
	"testing"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_apps_model "gitea.dev/models/slithub/apps"
	slithub_team_model "gitea.dev/models/slithub/team"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// X8-24: deleting an organisation (the S11 purge included) removes its S14 side rows.
func TestDeleteOrganizationClearsTeamRoleRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &slithub_team_model.TeamMaintainer{TeamID: 9001, UID: 2, OrgID: 6}))
	require.NoError(t, db.Insert(ctx, &slithub_team_model.TeamParent{TeamID: 9002, ParentID: 9001, OrgID: 6}))
	require.NoError(t, slithub_team_model.SetRepoRole(ctx, 6, 2, perm.AccessModeRead, 2))

	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 6})
	require.NoError(t, DeleteOrganization(ctx, org, false))
	for _, bean := range []any{new(slithub_team_model.TeamMaintainer), new(slithub_team_model.TeamParent), new(slithub_team_model.OrgRepoRole)} {
		n, err := db.GetEngine(ctx).Where("org_id = ?", 6).Count(bean)
		require.NoError(t, err)
		assert.Zero(t, n, "%T", bean)
	}
}

func TestDeleteOrganizationDeactivatesSAMLSource(t *testing.T) {
	t.Run("BR-ORG-01-029 #3 the purge of an organisation deactivates its SAML source", func(t *testing.T) {
		require.NoError(t, unittest.PrepareTestDatabase())
		ctx := t.Context()
		_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, cfg) VALUES (?, ?, ?, ?)", auth.SAML, "org-6", true, `{"OrgID":6}`)
		require.NoError(t, err)

		org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 6})
		require.NoError(t, DeleteOrganization(ctx, org, false))
		var on bool
		has, err := db.GetEngine(ctx).Table("login_source").Cols("is_active").Where("type = ? AND name = ?", auth.SAML, "org-6").Get(&on)
		require.NoError(t, err)
		require.True(t, has, "the source row stays, named after the organisation")
		assert.False(t, on)
	})
}

// TestDeleteOrganizationRefusesOrgWithApps (X13-32, D-116): the purge of an organisation that owns apps is refused
// before any repository is deleted, also on the account-deletion path that does not pass the soft delete.
func TestDeleteOrganizationRefusesOrgWithApps(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	bot := &user_model.User{Name: "org3-app-bot", LowerName: "org3-app-bot", Email: "org3-app-bot@noreply.example.org", Type: user_model.UserTypeBot}
	require.NoError(t, db.Insert(ctx, bot))
	require.NoError(t, db.Insert(ctx, &slithub_apps_model.App{OwnerID: 3, Name: "org3-app", LowerName: "org3-app", Visibility: "public", BotID: bot.ID}))
	count := func() int64 {
		n, err := repo_model.CountRepositories(ctx, repo_model.CountRepositoryOptions{OwnerID: 3})
		require.NoError(t, err)
		return n
	}
	before := count()
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	err := DeleteOrganization(ctx, org3, true)
	require.Error(t, err)
	assert.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.Contains(t, err.Error(), "org3-app")
	assert.Equal(t, before, count())
	unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
}
