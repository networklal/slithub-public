// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository // slithub: BR-IAM-04-016

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_role_model "gitea.dev/models/slithub/role"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTransferEndsOldOwnerRoles (contract X20a finding 9): a transfer ends the team and directory-group rows and every
// row with a custom role of the old organisation; other user and invited-group rows stay.
func TestTransferEndsOldOwnerRoles(t *testing.T) {
	registerNotifier()
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(ctx).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(ctx, &slithub_audit_model.ChainHead{ID: 1}))
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	newOwner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 5})
	require.True(t, repo.IsPrivate)
	require.EqualValues(t, 3, repo.OwnerID)
	require.NoError(t, repo.LoadOwner(ctx))

	custom := &slithub_role_model.Role{Scope: slithub_role_model.ScopeOrg, OwnerID: 3, Name: "x20a", BaseRole: "developer"}
	require.NoError(t, db.Insert(ctx, custom))
	rows := []*slithub_role_model.Assignment{
		{PrincipalType: slithub_role_model.PrincipalTeam, PrincipalID: 2, RoleKey: "developer"},
		{PrincipalType: slithub_role_model.PrincipalDirGroup, PrincipalID: 91, RoleKey: "developer"},
		{PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 8, RoleID: custom.ID},
		{PrincipalType: slithub_role_model.PrincipalGroup, PrincipalID: 6, RoleID: custom.ID},
		{PrincipalType: slithub_role_model.PrincipalGroup, PrincipalID: 7, RoleKey: "developer"},
		{PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: 9, RoleKey: "guest"},
	}
	for _, a := range rows {
		a.TargetType, a.TargetID = slithub_role_model.ScopeRepo, repo.ID
		require.NoError(t, db.Insert(ctx, a))
	}
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}) // in team 2 of org3

	require.NoError(t, transferOwnership(ctx, admin, newOwner.ID, newOwner.Name, repo, nil, nil))

	left, err := slithub_role_model.ListAssignments(ctx, slithub_role_model.ScopeRepo, repo.ID)
	require.NoError(t, err)
	got := make([]int64, 0, len(left))
	for _, a := range left {
		got = append(got, a.PrincipalID)
	}
	assert.ElementsMatch(t, []int64{7, 9}, got)
	removed, err := db.GetEngine(ctx).Where("action = ?", "role_unassign").Count(new(audit_model.Event))
	require.NoError(t, err)
	assert.EqualValues(t, 4, removed, "one record per removed row")
	moved := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repo.ID})
	p, err := access_model.GetIndividualUserRepoPermission(ctx, moved, member)
	require.NoError(t, err)
	assert.False(t, p.CanRead(unit.TypeCode), "the old team's member has no access")
}
