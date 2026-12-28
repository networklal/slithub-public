// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package team_test

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/erasure"
	slithub_team "gitea.dev/models/slithub/team"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mkTeam(t *testing.T, orgID int64, name string, mode perm.AccessMode, all bool) *organization.Team {
	t.Helper()
	tm := &organization.Team{OrgID: orgID, LowerName: name, Name: name, AccessMode: mode, IncludesAllRepositories: all}
	require.NoError(t, db.Insert(t.Context(), tm))
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: orgID, TeamID: tm.ID, Type: unit.TypeCode, AccessMode: mode}))
	return tm
}

func join(t *testing.T, tm *organization.Team, uid int64) {
	t.Helper()
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUser{OrgID: tm.OrgID, TeamID: tm.ID, UID: uid}))
	if ok, _ := organization.IsOrganizationMember(t.Context(), tm.OrgID, uid); !ok {
		require.NoError(t, db.Insert(t.Context(), &organization.OrgUser{OrgID: tm.OrgID, UID: uid}))
	}
}

func codeMode(t *testing.T, repoID, uid int64) perm.AccessMode {
	t.Helper()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo, u)
	require.NoError(t, err)
	return p.UnitAccessMode(unit.TypeCode)
}

func TestWouldCycle(t *testing.T) {
	parents := map[int64]int64{2: 1, 3: 2}
	assert.True(t, slithub_team.WouldCycle(parents, 1, 3))
	assert.True(t, slithub_team.WouldCycle(parents, 1, 1))
	assert.False(t, slithub_team.WouldCycle(parents, 3, 1))
	assert.False(t, slithub_team.WouldCycle(parents, 1, 0))
	assert.Equal(t, []int64{2, 1}, slithub_team.Ancestors(parents, 3))
	assert.ElementsMatch(t, []int64{2, 3}, slithub_team.Descendants(parents, 1))
	// a forged loop terminates
	assert.Len(t, slithub_team.Ancestors(map[int64]int64{4: 5, 5: 4}, 4), 1)
}

func TestExtendRepoPermissionParent(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	a := mkTeam(t, 3, "s14-a", perm.AccessModeWrite, false)
	require.NoError(t, db.Insert(ctx, &organization.TeamRepo{OrgID: 3, TeamID: a.ID, RepoID: 3}))
	b := mkTeam(t, 3, "s14-b", perm.AccessModeRead, false)
	c := mkTeam(t, 3, "s14-c", perm.AccessModeRead, false)
	require.NoError(t, db.Insert(ctx, &organization.TeamRepo{OrgID: 3, TeamID: c.ID, RepoID: 5}))
	require.NoError(t, slithub_team.SetParent(ctx, b.ID, 3, a.ID))
	require.NoError(t, slithub_team.SetParent(ctx, c.ID, 3, b.ID))
	join(t, b, 8)
	join(t, c, 9)
	join(t, a, 10)

	assert.Equal(t, perm.AccessModeWrite, codeMode(t, 3, 8), "child")
	assert.Equal(t, perm.AccessModeWrite, codeMode(t, 3, 9), "grandchild")
	assert.Equal(t, perm.AccessModeNone, codeMode(t, 5, 10), "parents gain nothing from children")

	// a team of another organisation linked by a forged row is ignored
	d := mkTeam(t, 6, "s14-d", perm.AccessModeWrite, true)
	e := mkTeam(t, 3, "s14-e", perm.AccessModeRead, false)
	require.NoError(t, db.Insert(ctx, &slithub_team.TeamParent{TeamID: e.ID, ParentID: d.ID, OrgID: 3}))
	join(t, e, 11)
	assert.Equal(t, perm.AccessModeNone, codeMode(t, 3, 11))
}

func TestBasePermissionFloor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	member := mkTeam(t, 3, "s14-empty", perm.AccessModeRead, false)
	join(t, member, 8)
	join(t, member, 29) // restricted
	assert.Equal(t, perm.AccessModeNone, codeMode(t, 3, 8))

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyOrgBasePermission, Value: "read"}})
	t.Cleanup(func() { registry.Replace(nil) })
	assert.Equal(t, perm.AccessModeRead, codeMode(t, 3, 8), "member gets base read")
	assert.Equal(t, perm.AccessModeNone, codeMode(t, 3, 29), "restricted account gets nothing")
	assert.Equal(t, perm.AccessModeNone, codeMode(t, 3, 12), "non-member gets nothing")
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: 3, UserID: 8, Mode: perm.AccessModeWrite}))
	require.NoError(t, access_model.RecalculateUserAccess(ctx, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}), 8))
	assert.Equal(t, perm.AccessModeWrite, codeMode(t, 3, 8), "higher direct grant wins")
}

func TestRepoRoleFloor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	member := mkTeam(t, 3, "s14-empty2", perm.AccessModeRead, false)
	join(t, member, 8)
	require.NoError(t, slithub_team.SetRepoRole(ctx, 3, 8, perm.AccessModeWrite, 2))
	assert.Equal(t, perm.AccessModeWrite, codeMode(t, 3, 8))
	ok, err := slithub_team.DeleteRepoRole(ctx, 3, 8)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, perm.AccessModeNone, codeMode(t, 3, 8))
}

func TestDeleteTeamRowsOrphansChildren(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, slithub_team.SetParent(ctx, 20, 3, 21))
	require.NoError(t, slithub_team.SetParent(ctx, 21, 3, 22))
	_, err := slithub_team.SetMaintainer(ctx, 21, 3, 4, true)
	require.NoError(t, err)
	require.NoError(t, slithub_team.DeleteTeamRows(ctx, 21))
	parents, err := slithub_team.OrgParents(ctx, 3)
	require.NoError(t, err)
	assert.Empty(t, parents)
	ok, err := slithub_team.IsMaintainer(ctx, 21, 4)
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestClearUser(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := slithub_team.SetMaintainer(ctx, 2, 3, 4, true)
	require.NoError(t, err)
	require.NoError(t, slithub_team.SetRepoRole(ctx, 3, 4, perm.AccessModeRead, 2))
	out, err := erasure.RunCleaners(ctx, 4)
	require.NoError(t, err)
	assert.EqualValues(t, 2, out["slithub_team_maintainer"]+out["slithub_org_repo_role"])
	ids, err := slithub_team.MaintainerIDs(ctx, 2)
	require.NoError(t, err)
	assert.Empty(t, ids)
}
