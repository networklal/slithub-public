// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org // slithub: BR-ORG-01-024

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRemoveLastHumanOwnerRefusedWithBotLeft: the Owners team (5) of org17 holds users 15 and 18; 18 becomes a bot.
func TestRemoveLastHumanOwnerRefusedWithBotLeft(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).ID(18).Cols("type").Update(&user_model.User{Type: user_model.UserTypeBot})
	require.NoError(t, err)
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 17})
	human := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 15})
	bot := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 18})
	owners := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 5})

	assert.True(t, organization.IsErrLastOrgOwner(RemoveOrgUser(ctx, org, human)))
	assert.True(t, organization.IsErrLastOrgOwner(RemoveTeamMember(ctx, owners, human)))
	unittest.AssertExistsAndLoadBean(t, &organization.TeamUser{TeamID: 5, UID: 15})

	require.NoError(t, RemoveTeamMember(ctx, owners, bot)) // a bot leaver passes
	unittest.AssertNotExistsBean(t, &organization.TeamUser{TeamID: 5, UID: 18})
}
