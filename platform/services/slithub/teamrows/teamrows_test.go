// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package teamrows_test

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_delegation_model "gitea.dev/models/slithub/delegation"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_team_model "gitea.dev/models/slithub/team"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	org_service "gitea.dev/services/org"
	"gitea.dev/services/slithub/teamrows"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
}

func events(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

// org 3: owner user 2, team 2 with members 2 and 4.
func TestDeleteTeamRecordsInTransaction(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	parent := &organization.Team{OrgID: 3, Name: "x8-parent", AccessMode: perm.AccessModeRead}
	child := &organization.Team{OrgID: 3, Name: "x8-child", AccessMode: perm.AccessModeRead}
	require.NoError(t, org_service.NewTeam(ctx, parent))
	require.NoError(t, org_service.NewTeam(ctx, child))
	require.NoError(t, org_service.AddTeamMember(ctx, parent, member))
	_, err := slithub_team_model.SetMaintainer(ctx, parent.ID, 3, member.ID, true)
	require.NoError(t, err)
	require.NoError(t, slithub_team_model.SetParent(ctx, child.ID, 3, parent.ID))

	require.NoError(t, org_service.DeleteTeam(ctx, parent))
	assert.EqualValues(t, 1, events(t, teamrows.ActionTeamMaintainerRemove))
	assert.EqualValues(t, 1, events(t, teamrows.ActionTeamParentSet))
	ok, err := slithub_team_model.IsMaintainer(ctx, parent.ID, member.ID)
	require.NoError(t, err)
	assert.False(t, ok)
	parents, err := slithub_team_model.OrgParents(ctx, 3)
	require.NoError(t, err)
	assert.Zero(t, parents[child.ID])
}

func TestDeleteTeamRemovesAssignments(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	tm := &organization.Team{OrgID: 3, Name: "s29-roles", AccessMode: perm.AccessModeRead}
	require.NoError(t, org_service.NewTeam(ctx, tm))
	_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: "team", PrincipalID: tm.ID, RoleKey: "triage"})
	require.NoError(t, err)
	require.NoError(t, org_service.DeleteTeam(ctx, tm))
	assert.EqualValues(t, 1, events(t, teamrows.ActionRoleUnassign))
	rows, err := slithub_role_model.ListPrincipalAssignments(ctx, "team", tm.ID)
	require.NoError(t, err)
	assert.Empty(t, rows)
}

func TestRemoveOrgUserRecordsRepoRole(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	require.NoError(t, slithub_team_model.SetRepoRole(ctx, 3, member.ID, perm.AccessModeWrite, 2))
	_, err := slithub_team_model.SetMaintainer(ctx, 2, 3, member.ID, true)
	require.NoError(t, err)

	require.NoError(t, org_service.RemoveOrgUser(ctx, org, member))
	assert.EqualValues(t, 1, events(t, teamrows.ActionOrgRepoRoleRemove))
	assert.EqualValues(t, 1, events(t, teamrows.ActionTeamMaintainerRemove))
	role, err := slithub_team_model.GetRepoRole(ctx, 3, member.ID)
	require.NoError(t, err)
	assert.Nil(t, role)
}

// TestRemoveOrgUserEndsOrganisationRole: X15-04 (D-136, BR-IAM-04-016) leaving the organisation deletes the
// organisation-scope user rows with one role_unassign each; team, repository and directory-group rows stay.
func TestRemoveOrgUserEndsOrganisationRole(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	set := func(targetType string, targetID int64, principalType string, principalID int64, key string) {
		_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: targetType, TargetID: targetID,
			PrincipalType: principalType, PrincipalID: principalID, RoleKey: key, CreatedBy: 2})
		require.NoError(t, err)
	}
	set("org", 3, "user", member.ID, "developer")
	set("org", 3, "team", 2, "reporter")
	set("repo", repo.ID, "user", member.ID, "guest")
	set("org", 3, "dirgroup", 9999, "reporter")
	g, err := slithub_role_model.ResolveRepoRole(ctx, repo, member)
	require.NoError(t, err)
	require.Equal(t, perm.AccessModeWrite, g.UnitMode(unit.TypeCode), "control: the organisation row grants write")
	pm, err := slithub_role_model.PackageMode(ctx, 3, member.ID)
	require.NoError(t, err)
	require.Equal(t, perm.AccessModeWrite, pm, "control: developer packages write")

	require.NoError(t, org_service.RemoveOrgUser(ctx, org, member))
	unittest.AssertNotExistsBean(t, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: "user", PrincipalID: member.ID})
	unittest.AssertExistsAndLoadBean(t, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: "team", PrincipalID: 2})
	unittest.AssertExistsAndLoadBean(t, &slithub_role_model.Assignment{TargetType: "repo", TargetID: repo.ID, PrincipalType: "user", PrincipalID: member.ID})
	unittest.AssertExistsAndLoadBean(t, &slithub_role_model.Assignment{TargetType: "org", TargetID: 3, PrincipalType: "dirgroup", PrincipalID: 9999})

	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(teamrows.ActionRoleUnassign)).Find(&es))
	require.Len(t, es, 1)
	md := audit_model.DecodeMetadata(es[0].Metadata)
	before, after := md["before"].(map[string]any), md["after"].(map[string]any)
	assert.Equal(t, "developer", before["role"])
	assert.Equal(t, "org", before["target_type"])
	assert.EqualValues(t, 3, before["target_id"])
	assert.Equal(t, "user", before["principal_type"])
	assert.EqualValues(t, member.ID, before["principal_id"])
	assert.Equal(t, "none", after["role"])
	assert.EqualValues(t, member.ID, after["principal_id"])

	g, err = slithub_role_model.ResolveRepoRole(ctx, repo, member)
	require.NoError(t, err)
	assert.Less(t, g.UnitMode(unit.TypeCode), perm.AccessModeWrite, "write on repository 3 is gone")
	pm, err = slithub_role_model.PackageMode(ctx, 3, member.ID)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeNone, pm)
}

// X15-19 (D-143): a consent ends with the membership; a member who leaves and rejoins must consent again.
func TestRemoveOrgUserDeletesConsent(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	require.NoError(t, slithub_delegation_model.SetConsent(ctx, member.ID, org.ID))
	require.NoError(t, slithub_delegation_model.SetConsent(ctx, member.ID, 6))

	require.NoError(t, org_service.RemoveOrgUser(ctx, org, member))
	require.NoError(t, organization.AddOrgUser(ctx, org.ID, member.ID))
	ok, err := slithub_delegation_model.HasConsent(ctx, member.ID, org.ID)
	require.NoError(t, err)
	assert.False(t, ok)
	ok, err = slithub_delegation_model.HasConsent(ctx, member.ID, 6)
	require.NoError(t, err)
	assert.True(t, ok, "the consent for another organisation stays")
}
