// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package org_test

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	org_service "gitea.dev/services/org"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTeamAndMemberValues(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	last := func(action audit_model.Action) map[string]any {
		var es []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(action)).Find(&es))
		require.Len(t, es, 1, action)
		return audit_model.DecodeMetadata(es[0].Metadata)
	}
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	team := &organization.Team{OrgID: org.ID, Name: "x27", AccessMode: perm.AccessModeRead, Units: []*organization.TeamUnit{{OrgID: org.ID, Type: unit.TypeIssues, AccessMode: perm.AccessModeRead}}}
	require.NoError(t, org_service.NewTeam(ctx, team))
	assert.Equal(t, "x27", last(audit_model.OrganizationTeamAdd)["team"])
	require.NoError(t, org_service.AddTeamMember(ctx, team, member))
	team.Units[0].ID, team.Units[0].AccessMode = 0, perm.AccessModeWrite
	require.NoError(t, org_service.UpdateTeam(ctx, team, true, false))
	md := last(audit_model.OrganizationTeamUpdate)
	assert.Equal(t, map[string]any{"repo.issues": "read"}, md["before"].(map[string]any)["units"])
	assert.Equal(t, map[string]any{"repo.issues": "write"}, md["after"].(map[string]any)["units"])

	require.NoError(t, org_service.RemoveOrgUser(ctx, org, member))
	md = last(audit_model.OrganizationMemberRemove)
	assert.Contains(t, md["before"].(map[string]any)["team_ids"], float64(team.ID))
	assert.Nil(t, md["after"])
	require.NoError(t, org_service.AddTeamMember(ctx, team, member))
	require.NoError(t, org_service.DeleteTeam(ctx, team))
	assert.Equal(t, []any{float64(member.ID)}, last(audit_model.OrganizationTeamRemove)["before"].(map[string]any)["member_ids"])
}
