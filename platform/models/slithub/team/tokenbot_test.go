// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package team

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// only the bot of a group token, on its own administrator team, gains administrator access (A-418 (1))
func TestTokenBotFloor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &tokenscope.ResourceToken{UserID: 900, Kind: tokenscope.KindGroup, Role: tokenscope.RoleMaintainer, OrgID: 3, TeamID: 70, CreatedBy: 2}))
	bot := &user_model.User{ID: 900, Type: user_model.UserTypeBot}
	for name, c := range map[string]struct {
		user *user_model.User
		team organization.Team
		want perm.AccessMode
	}{
		"maintainer bot": {bot, organization.Team{ID: 70, AccessMode: perm.AccessModeAdmin}, perm.AccessModeAdmin},
		"developer bot":  {bot, organization.Team{ID: 70, AccessMode: perm.AccessModeWrite}, perm.AccessModeNone},
		"another team":   {bot, organization.Team{ID: 71, AccessMode: perm.AccessModeAdmin}, perm.AccessModeNone},
		"a person":       {&user_model.User{ID: 900}, organization.Team{ID: 70, AccessMode: perm.AccessModeAdmin}, perm.AccessModeNone},
		"another bot":    {&user_model.User{ID: 901, Type: user_model.UserTypeBot}, organization.Team{ID: 70, AccessMode: perm.AccessModeAdmin}, perm.AccessModeNone},
	} {
		got, err := tokenBotFloor(ctx, organization.TeamList{&c.team}, c.user, perm.AccessModeNone)
		require.NoError(t, err)
		assert.Equal(t, c.want, got, name)
	}
}
