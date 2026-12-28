// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrator_test // slithub: BR-MIG-04-014

import (
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/audit"
	org_service "gitea.dev/services/org"
	"gitea.dev/services/slithub/migrator"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestMessages(t *testing.T) {
	for _, a := range []audit_model.Action{migrator.ActionGrant, migrator.ActionRevoke} {
		message, ok := audit_model.MessageTemplate(a)
		require.True(t, ok)
		assert.Contains(t, message, "{grantee}")
	}
}

func TestMigratorEvents(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	ctx := audit.WithDoer(t.Context(), doer)
	var seen int64
	// next returns the messages written since the last call
	next := func() string {
		var es []*audit_model.Event
		require.NoError(t, db.GetEngine(ctx).Where("id > ?", seen).In("action", string(migrator.ActionGrant), string(migrator.ActionRevoke)).Asc("id").Find(&es))
		out := make([]string, 0, len(es))
		for _, e := range es {
			seen = e.ID
			assert.EqualValues(t, 2, e.ActorID)
			out = append(out, strings.TrimSpace(e.Message))
		}
		return strings.Join(out, "\n")
	}
	has := func(verb, grantee string) {
		got := next()
		assert.Equal(t, 1, strings.Count(got, "migration permission"), got)
		assert.Contains(t, got, verb)
		assert.Contains(t, got, grantee)
	}

	team := &organization.Team{OrgID: 3, Name: "movers", CanCreateOrgRepo: true}
	require.NoError(t, org_service.NewTeam(ctx, team))
	has("Granted", "team movers")
	require.NoError(t, org_service.NewTeam(ctx, &organization.Team{OrgID: 3, Name: "plain"}))
	assert.Empty(t, next())
	require.NoError(t, org_service.AddTeamMember(ctx, team, member))
	has("Granted", member.Name+" through team movers")
	require.NoError(t, org_service.RemoveTeamMember(ctx, team, member))
	has("Revoked", member.Name+" through team movers")
	team.Description = "x"
	require.NoError(t, org_service.UpdateTeam(ctx, team, false, false))
	assert.Empty(t, next())
	team.CanCreateOrgRepo = false
	require.NoError(t, org_service.UpdateTeam(ctx, team, false, false))
	has("Revoked", "team movers")
	team.CanCreateOrgRepo = true
	require.NoError(t, org_service.UpdateTeam(ctx, team, false, false))
	has("Granted", "team movers")
	require.NoError(t, org_service.DeleteTeam(ctx, team))
	has("Revoked", "team movers")

	owners := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 1})
	require.NoError(t, org_service.AddTeamMember(ctx, owners, member))
	assert.Empty(t, next(), "the Owners team is no migrator team")
}
