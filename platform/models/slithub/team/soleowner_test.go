// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package team_test

import (
	"testing"

	"gitea.dev/models/perm"
	slithub_team "gitea.dev/models/slithub/team"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Teams of organisation IDs without fixtures; uids 9050 and 9051 hold no fixture rows.
func TestSoleOwnerTeams(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	sole := mkTeam(t, 9001, "owners", perm.AccessModeOwner, false)
	join(t, sole, 9050)
	shared := mkTeam(t, 9002, "owners", perm.AccessModeOwner, false)
	join(t, shared, 9050)
	join(t, shared, 9051)
	devs := mkTeam(t, 9003, "devs", perm.AccessModeWrite, false)
	join(t, devs, 9050)

	teams, err := slithub_team.SoleOwnerTeams(t.Context(), 9050)
	require.NoError(t, err)
	require.Len(t, teams, 1, "one of two owners and a non-owner team do not count")
	assert.Equal(t, sole.ID, teams[0].ID)

	teams, err = slithub_team.SoleOwnerTeams(t.Context(), 9051)
	require.NoError(t, err)
	assert.Empty(t, teams)
}
