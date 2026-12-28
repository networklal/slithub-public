// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package outside

import (
	"fmt"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_outside_model "gitea.dev/models/slithub/outside"
	slithub_role_model "gitea.dev/models/slithub/role"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	slithub_share_model "gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	org_service "gitea.dev/services/org"
	repo_service "gitea.dev/services/repository"
	slithub_role "gitea.dev/services/slithub/role"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: user 1 is a site administrator, user 2 owns organisation 3, user 4 is a member of organisation 3 in a
// team that is not the Owners team, repository 3 belongs to organisation 3.
func prepare(t *testing.T) (*organization.Organization, *repo_model.Repository) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	return unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3}), unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
}

func user(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func TestConvertRefusesOwnerMember(t *testing.T) {
	org, repo := prepare(t)
	err := ConvertToOutside(t.Context(), user(t, 1), org, user(t, 2), []string{repo.Name}, "read")
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), "rule owner_member")
	err = ConvertToOutside(t.Context(), user(t, 4), org, user(t, 2), []string{repo.Name}, "read")
	require.ErrorIs(t, err, util.ErrPermissionDenied)
}

func TestConvertToOutsideSelectedOnlyAndReinstate(t *testing.T) {
	org, repo := prepare(t)
	ctx := t.Context()
	teams, err := organization.GetUserOrgTeams(ctx, org.ID, 4)
	require.NoError(t, err)
	require.NotEmpty(t, teams)
	require.NoError(t, ConvertToOutside(ctx, user(t, 2), org, user(t, 4), []string{repo.Name}, "write"))
	member, err := organization.IsOrganizationMember(ctx, org.ID, 4)
	require.NoError(t, err)
	assert.False(t, member)
	c := unittest.AssertExistsAndLoadBean(t, &repo_model.Collaboration{RepoID: repo.ID, UserID: 4})
	assert.EqualValues(t, 2, c.Mode)
	s, err := slithub_outside_model.GetSnapshot(ctx, slithub_outside_model.KindMember, org.ID, 0, 4)
	require.NoError(t, err)
	require.NotNil(t, s)
	assert.Equal(t, slithub_outside_model.ReasonConvert, s.Reason)

	// TestReinstateRestoresExactly: teams back, the added collaboration removed, the snapshot gone
	require.NoError(t, ReinstateMember(ctx, user(t, 2), org, user(t, 4)))
	member, err = organization.IsOrganizationMember(ctx, org.ID, 4)
	require.NoError(t, err)
	assert.True(t, member)
	for _, team := range teams {
		ok, err := organization.IsTeamMember(ctx, org.ID, team.ID, 4)
		require.NoError(t, err)
		assert.True(t, ok, team.Name)
	}
	unittest.AssertNotExistsBean(t, &repo_model.Collaboration{RepoID: repo.ID, UserID: 4})
	s, err = slithub_outside_model.GetSnapshot(ctx, slithub_outside_model.KindMember, org.ID, 0, 4)
	require.NoError(t, err)
	assert.Nil(t, s)
	unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionMemberReinstate})
}

func TestListFormerCollaboratorsRefusesReader(t *testing.T) {
	_, repo := prepare(t)
	_, _, err := ListFormerCollaborators(t.Context(), user(t, 8), repo, db.ListOptions{})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "collaborator: rule assign_roles")
	err = ReinstateCollaborator(t.Context(), user(t, 8), repo, user(t, 4))
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	_, _, err = ListFormerCollaborators(t.Context(), user(t, 2), repo, db.ListOptions{})
	require.NoError(t, err)
}

// X12a 4.9: reinstatement restores nothing on a repository that left the organisation after the snapshot.
func TestReinstateMemberSkipsTransferredRepository(t *testing.T) {
	org, a := prepare(t)
	ctx := t.Context()
	b := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 5})
	require.Equal(t, org.ID, b.OwnerID)
	d := slithub_outside_model.Data{
		Roles: []slithub_outside_model.RoleRow{
			{TargetType: slithub_role_model.ScopeRepo, TargetID: a.ID, RoleKey: slithub_role_model.KeyReporter},
			{TargetType: slithub_role_model.ScopeRepo, TargetID: b.ID, RoleKey: slithub_role_model.KeyReporter},
		},
		Collaborations: []slithub_outside_model.Collab{{RepoID: a.ID, Mode: 2}, {RepoID: b.ID, Mode: 2}},
		Watches:        []int64{a.ID, b.ID},
	}
	raw, err := json.Marshal(d)
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &slithub_outside_model.Snapshot{Kind: slithub_outside_model.KindMember, OrgID: org.ID, UserID: 4, Reason: slithub_outside_model.ReasonConvert, Data: string(raw), CreatedUnix: time.Now().Unix()}))
	_, err = db.GetEngine(ctx).Exec("UPDATE repository SET owner_id = ? WHERE id = ?", 2, b.ID)
	require.NoError(t, err)

	require.NoError(t, ReinstateMember(ctx, user(t, 2), org, user(t, 4)))
	for id, want := range map[int64]bool{a.ID: true, b.ID: false} {
		ok, err := repo_model.IsCollaborator(ctx, id, 4)
		require.NoError(t, err)
		assert.Equal(t, want, ok, "collaboration on %d", id)
		row, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, id, slithub_role_model.PrincipalUser, 4)
		require.NoError(t, err)
		assert.Equal(t, want, row != nil, "role row on %d", id)
		assert.Equal(t, want, repo_model.IsWatchingRepo(ctx, 4, id), "watch on %d", id)
	}
}

func countEvents(t *testing.T, action string) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Where("action = ?", action).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

// repoHolder gives user 8 a repository custom role developer + assign_roles on repo (a delegated holder below Owner).
func repoHolder(t *testing.T, repo *repo_model.Repository) {
	t.Helper()
	r := &slithub_role_model.Role{Scope: slithub_role_model.ScopeRepo, OwnerID: repo.ID, Name: "holder", BaseRole: slithub_role_model.KeyDeveloper}
	r.SetPermissions([]string{slithub_role_model.PermAssignRoles})
	require.NoError(t, slithub_role_model.CreateRole(t.Context(), r))
	_, err := slithub_role_model.SetAssignment(t.Context(), &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeRepo, TargetID: repo.ID,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 8, RoleID: r.ID, CreatedBy: 1})
	require.NoError(t, err)
}

// X13-13: conversion is refused while a directory-group binding keeps organisation-wide access.
func TestConvertToOutsideWithDirGroupBinding(t *testing.T) {
	org, repo := prepare(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (2, ?, ?, ?, '{}', 1, 1)", "ldap-x13", true, false)
	require.NoError(t, err)
	var src int64
	_, err = db.GetEngine(ctx).Table("login_source").Where("name = ?", "ldap-x13").Cols("id").Get(&src)
	require.NoError(t, err)
	g, err := slithub_role_model.GetOrCreateDirGroup(ctx, src, "devs", 1)
	require.NoError(t, err)
	_, err = slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeOrg, TargetID: org.ID,
		PrincipalType: slithub_role_model.PrincipalDirGroup, PrincipalID: g.ID, RoleKey: slithub_role_model.KeyDeveloper})
	require.NoError(t, err)
	_, _, err = slithub_role_model.SetDirMembers(ctx, 4, src, []string{"devs"})
	require.NoError(t, err)

	err = ConvertToOutside(ctx, user(t, 2), org, user(t, 4), []string{repo.Name}, "read")
	require.ErrorIs(t, err, util.ErrAlreadyExist)
	assert.Contains(t, err.Error(), "user: rule org_wide_access")
	assert.Contains(t, err.Error(), fmt.Sprintf("dirgroup:%d", g.ID))
	member, err := organization.IsOrganizationMember(ctx, org.ID, 4)
	require.NoError(t, err)
	assert.True(t, member, "the transaction rolled back")
	assert.Zero(t, countEvents(t, "role_unassign"))
	assert.Zero(t, countEvents(t, string(ActionMemberConvertOutside)))

	_, err = slithub_role_model.DeleteAssignment(ctx, slithub_role_model.ScopeOrg, org.ID, slithub_role_model.PrincipalDirGroup, g.ID)
	require.NoError(t, err)
	require.NoError(t, ConvertToOutside(ctx, user(t, 2), org, user(t, 4), []string{repo.Name}, "read"))
	member, err = organization.IsOrganizationMember(ctx, org.ID, 4)
	require.NoError(t, err)
	assert.False(t, member)
}

// X13-25: a delegated holder below Owner cannot remove an Admin collaboration; a Read one he can.
func TestRemoveAdminCollaboratorCapped(t *testing.T) {
	_, repo := prepare(t)
	ctx := t.Context()
	repoHolder(t, repo)
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, user(t, 12), perm.AccessModeAdmin))
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, user(t, 5), perm.AccessModeRead))
	err := RemoveCollaborator(ctx, user(t, 8), repo, user(t, 12))
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "role: rule assign_cap: you may not assign a role above your own")
	ok, err := repo_model.IsCollaborator(ctx, repo.ID, 12)
	require.NoError(t, err)
	assert.True(t, ok, "the admin collaboration stays")
	s, err := slithub_outside_model.GetSnapshot(ctx, slithub_outside_model.KindCollaborator, repo.OwnerID, repo.ID, 12)
	require.NoError(t, err)
	assert.Nil(t, s, "no snapshot")
	require.NoError(t, RemoveCollaborator(ctx, user(t, 8), repo, user(t, 5)))
	ok, err = repo_model.IsCollaborator(ctx, repo.ID, 5)
	require.NoError(t, err)
	assert.False(t, ok)
}

// S32 6(b): converting back to member restores team rows and drops the collaborations those teams reach.
func TestConvertToMember(t *testing.T) {
	org, repo := prepare(t)
	ctx := t.Context()
	teams, err := organization.GetUserOrgTeams(ctx, org.ID, 4)
	require.NoError(t, err)
	require.NotEmpty(t, teams)
	require.NoError(t, ConvertToOutside(ctx, user(t, 2), org, user(t, 4), []string{repo.Name}, "write"))
	ids := make([]int64, 0, len(teams))
	for _, tm := range teams {
		ids = append(ids, tm.ID)
	}
	require.NoError(t, ConvertToMember(ctx, user(t, 2), org, user(t, 4), ids))
	member, err := organization.IsOrganizationMember(ctx, org.ID, 4)
	require.NoError(t, err)
	assert.True(t, member)
	for _, tm := range teams {
		ok, err := organization.IsTeamMember(ctx, org.ID, tm.ID, 4)
		require.NoError(t, err)
		assert.True(t, ok, tm.Name)
	}
	assert.Positive(t, countEvents(t, string(ActionOutsideConvertMember)))
}

// S32 6(b): a delegated holder at Developer cannot reinstate an Owner snapshot.
func TestReinstateCollaboratorCapped(t *testing.T) {
	_, repo := prepare(t)
	ctx := t.Context()
	repoHolder(t, repo)
	raw, err := json.Marshal(slithub_outside_model.Data{Collaborations: []slithub_outside_model.Collab{{RepoID: repo.ID, Mode: int(perm.AccessModeAdmin)}}})
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &slithub_outside_model.Snapshot{Kind: slithub_outside_model.KindCollaborator, OrgID: repo.OwnerID, RepoID: repo.ID, UserID: 12,
		Reason: slithub_outside_model.ReasonRemove, Data: string(raw), CreatedUnix: time.Now().Unix()}))
	err = ReinstateCollaborator(ctx, user(t, 8), repo, user(t, 12))
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule assign_cap")
	ok, err := repo_model.IsCollaborator(ctx, repo.ID, 12)
	require.NoError(t, err)
	assert.False(t, ok)
}

// S32 024 Rule 2: a SCIM-managed account becomes a collaborator of an organisation repository it is not a member of.
func TestManagedAccountIsCollaborator(t *testing.T) {
	_, repo := prepare(t)
	ctx := t.Context()
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindUser, LocalID: 5, ExternalID: "ext-5", UserName: "user5"}))
	require.True(t, slithub_scim_model.IsSCIMUser(ctx, 5))
	require.NoError(t, slithub_role.SetCollaboratorRole(ctx, user(t, 2), repo, user(t, 5), slithub_role_model.KeyTriage, 0))
	ok, err := repo_model.IsCollaborator(ctx, repo.ID, 5)
	require.NoError(t, err)
	assert.True(t, ok)
}

// TestConvertToOutsideRecordsOrgRoleRows: X15-04 a converted member loses his organisation-scope row through the
// removal hook (one role_unassign) and member_convert_outside still lists it in roles.
func TestConvertToOutsideRecordsOrgRoleRows(t *testing.T) {
	org, repo := prepare(t)
	ctx := t.Context()
	_, err := slithub_role_model.SetAssignment(ctx, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeOrg, TargetID: org.ID,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 4, RoleKey: "developer", CreatedBy: 2})
	require.NoError(t, err)
	require.NoError(t, ConvertToOutside(ctx, user(t, 2), org, user(t, 4), []string{repo.Name}, "write"))
	unittest.AssertNotExistsBean(t, &slithub_role_model.Assignment{TargetType: slithub_role_model.ScopeOrg, TargetID: org.ID,
		PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 4})

	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", "role_unassign").Find(&es))
	require.Len(t, es, 1)
	before := audit_model.DecodeMetadata(es[0].Metadata)["before"].(map[string]any)
	assert.Equal(t, "org", before["target_type"])
	assert.EqualValues(t, 4, before["principal_id"])

	ev := unittest.AssertExistsAndLoadBean(t, &audit_model.Event{Action: ActionMemberConvertOutside})
	roles := audit_model.DecodeMetadata(ev.Metadata)["before"].(map[string]any)["roles"].([]any)
	require.Len(t, roles, 1)
	r := roles[0].(map[string]any)
	assert.Equal(t, "org", r["target_type"])
	assert.EqualValues(t, org.ID, r["target_id"])
	assert.Equal(t, "developer", r["role_key"])
}

// X15-12: a repository added at conversion that left the organisation keeps the collaboration its new owner gave.
func TestReinstateMemberLeavesCollaborationOnTransferredAddedRepository(t *testing.T) {
	org, _ := prepare(t)
	ctx := t.Context()
	b := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 5})
	require.Equal(t, org.ID, b.OwnerID)
	raw, err := json.Marshal(slithub_outside_model.Data{AddedRepoIDs: []int64{b.ID}})
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &slithub_outside_model.Snapshot{Kind: slithub_outside_model.KindMember, OrgID: org.ID, UserID: 4, Reason: slithub_outside_model.ReasonConvert, Data: string(raw), CreatedUnix: time.Now().Unix()}))
	_, err = db.GetEngine(ctx).Exec("UPDATE repository SET owner_id = ? WHERE id = ?", 2, b.ID)
	require.NoError(t, err)
	b = unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 5})
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, b, user(t, 4), perm.AccessModeWrite))

	require.NoError(t, ReinstateMember(ctx, user(t, 2), org, user(t, 4)))
	ok, err := repo_model.IsCollaborator(ctx, b.ID, 4)
	require.NoError(t, err)
	assert.True(t, ok, "the new owner's collaboration stays")
}

// X15-12: the cap refusal of RemoveCollaborator leaves the collaboration, the role row and the snapshots unchanged.
func TestRemoveCollaboratorChecksCapInTransaction(t *testing.T) {
	_, repo := prepare(t)
	ctx := t.Context()
	repoHolder(t, repo)
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, user(t, 12), perm.AccessModeAdmin))
	before, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalUser, 12)
	require.NoError(t, err)
	snaps, err := db.GetEngine(ctx).Count(new(slithub_outside_model.Snapshot))
	require.NoError(t, err)

	err = RemoveCollaborator(ctx, user(t, 8), repo, user(t, 12))
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "role: rule assign_cap")
	ok, err := repo_model.IsCollaborator(ctx, repo.ID, 12)
	require.NoError(t, err)
	assert.True(t, ok)
	after, err := slithub_role_model.GetAssignment(ctx, slithub_role_model.ScopeRepo, repo.ID, slithub_role_model.PrincipalUser, 12)
	require.NoError(t, err)
	assert.Equal(t, before, after, "role row unchanged")
	n, err := db.GetEngine(ctx).Count(new(slithub_outside_model.Snapshot))
	require.NoError(t, err)
	assert.Equal(t, snaps, n, "no snapshot row")
}

// X21a finding 16: a share of a parent group is an organisation-wide path too.
func TestConvertRefusesParentShare(t *testing.T) {
	org, repo := prepare(t)
	ctx := t.Context()
	grouptree.Replace([]grouptree.Node{{OrgID: org.ID, ParentID: 17, Segment: "sub", Depth: 2}}, map[int64]string{17: "org17"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	owners, err := organization.GetOwnerTeam(ctx, 6)
	require.NoError(t, err)
	require.NoError(t, org_service.AddTeamMember(ctx, owners, user(t, 4)))
	require.NoError(t, db.Insert(ctx, &slithub_share_model.Share{Kind: slithub_share_model.KindGroup, TargetID: 17, GroupID: 6, MaxRole: "developer"}))
	err = ConvertToOutside(ctx, user(t, 2), org, user(t, 4), []string{repo.Name}, "read")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule org_wide_access")
	assert.Contains(t, err.Error(), "share:org6")

	// a private receiving group the doer is no member of is not named (BR-ORG-02-027)
	_, err = db.GetEngine(ctx).ID(6).Cols("visibility").Update(&user_model.User{Visibility: structs.VisibleTypePrivate})
	require.NoError(t, err)
	err = ConvertToOutside(ctx, user(t, 2), org, user(t, 4), []string{repo.Name}, "read")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule org_wide_access")
	assert.Contains(t, err.Error(), "share:a group you cannot see")
	assert.NotContains(t, err.Error(), "org6")
}
