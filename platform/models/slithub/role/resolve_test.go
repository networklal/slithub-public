// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role_test

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/erasure"
	slithub_role "gitea.dev/models/slithub/role"
	"gitea.dev/models/slithub/role/rolecond"
	slithub_userclass "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: repo 3 is a private repository of organisation 3, repo 2 a private repository of user 2, repo 1 a
// public repository of user 2; user 8 has no path to any of them.
const (
	orgRepoID      = 3
	orgID          = 3
	personalRepoID = 2
	strangerID     = 8
)

func assign(t *testing.T, targetType string, targetID int64, principalType string, principalID int64, key string, roleID int64) {
	t.Helper()
	_, err := slithub_role.SetAssignment(t.Context(), &slithub_role.Assignment{TargetType: targetType, TargetID: targetID,
		PrincipalType: principalType, PrincipalID: principalID, RoleKey: key, RoleID: roleID, CreatedBy: 1})
	require.NoError(t, err)
}

func permOf(t *testing.T, repoID, uid int64) *access_model.Permission {
	t.Helper()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo, u)
	require.NoError(t, err)
	return &p
}

func TestNoRoleExceedsMatrix(t *testing.T) {
	custom := &slithub_role.Role{Scope: slithub_role.ScopeInstance, Name: "dev-plus", BaseRole: slithub_role.KeyDeveloper}
	for _, repoID := range []int64{orgRepoID, personalRepoID, 1} {
		for _, row := range append(slithub_role.Matrix(), slithub_role.Row{Key: "custom"}) {
			require.NoError(t, unittest.PrepareTestDatabase())
			repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: repoID})
			want, key, roleID := row, row.Key, int64(0)
			if row.Key == "custom" {
				custom.ID = 0
				custom.SetPermissions([]string{slithub_role.PermManageDeployTokens})
				require.NoError(t, slithub_role.CreateRole(t.Context(), custom))
				want, key, roleID = custom.Row(), "", custom.ID
			}
			assign(t, slithub_role.ScopeRepo, repoID, slithub_role.PrincipalUser, strangerID, key, roleID)
			p := permOf(t, repoID, strangerID)
			floor := perm.AccessModeNone
			if !repo.IsPrivate {
				floor = perm.AccessModeRead
			}
			for _, u := range slithub_role.MatrixUnits {
				if _, err := repo.GetUnit(t.Context(), u); err != nil {
					continue
				}
				assert.Equal(t, max(floor, want.UnitMode(u)), p.UnitAccessMode(u), "repo %d role %s unit %d", repoID, row.Key, u)
			}
			assert.Equal(t, max(floor, want.Mode), p.AccessMode, "repo %d role %s", repoID, row.Key)
		}
	}
}

func TestResolveHighestWins(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	member(t, strangerID, orgID) // X15-04 precondition: an organisation-scope row reaches members only
	assign(t, slithub_role.ScopeRepo, orgRepoID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyGuest, 0)
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyDeveloper, 0)
	p := permOf(t, orgRepoID, strangerID)
	assert.Equal(t, perm.AccessModeWrite, p.UnitAccessMode(unit.TypeCode))
	assert.Equal(t, perm.AccessModeWrite, p.AccessMode)
}

func TestResolveOrgAncestor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	member(t, strangerID, orgID) // X15-04 precondition: an organisation-scope row reaches members only
	// an assignment on the owner organisation reaches its repositories (subgroups resolve through grouptree.Ancestors)
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyReporter, 0)
	assert.Equal(t, perm.AccessModeRead, permOf(t, orgRepoID, strangerID).UnitAccessMode(unit.TypeCode))
	assert.Equal(t, perm.AccessModeNone, permOf(t, personalRepoID, strangerID).UnitAccessMode(unit.TypeCode), "other owner not reached")
	// X12-35: an assignment on a parent group reaches a subgroup repository (contract S29 6(b)); repository 24 is a
	// private repository of organisation 17, made a child of organisation 3 here.
	const subRepoID = 24
	assert.Equal(t, perm.AccessModeNone, permOf(t, subRepoID, strangerID).UnitAccessMode(unit.TypeCode), "control: no tree, no reach")
	grouptree.Replace([]grouptree.Node{{OrgID: 17, ParentID: orgID, Segment: "c", Depth: 2}}, map[int64]string{orgID: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	assert.Equal(t, perm.AccessModeRead, permOf(t, subRepoID, strangerID).UnitAccessMode(unit.TypeCode), "parent group role reaches the subgroup repository")
}

// loadRepo1 loads public repository 1 with its units (X12-32 tests).
func loadRepo1(t *testing.T) (*repo_model.Repository, *user_model.User) {
	t.Helper()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, repo.LoadUnits(t.Context()))
	return repo, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: strangerID})
}

func TestApplyRepoRoleKeepsUpstreamFloors(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo, u8 := loadRepo1(t)
	found := false
	for _, ru := range repo.Units {
		if ru.Type == unit.TypeIssues {
			ru.EveryoneAccessMode, found = perm.AccessModeWrite, true
		}
	}
	require.True(t, found, "repository 1 has an issues unit")
	assign(t, slithub_role.ScopeRepo, 1, slithub_role.PrincipalUser, strangerID, slithub_role.KeyGuest, 0)

	_, out, err := slithub_role.ApplyRepoRole(ctx, repo, u8, perm.AccessModeRead, nil)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeWrite, out[unit.TypeIssues], "nil map: the everyone floor stays")

	_, out, err = slithub_role.ApplyRepoRole(ctx, repo, u8, perm.AccessModeRead, map[unit.Type]perm.AccessMode{unit.TypeCode: perm.AccessModeRead})
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeWrite, out[unit.TypeIssues], "unit absent from the map: the everyone floor stays")
	assert.Equal(t, perm.AccessModeRead, out[unit.TypeCode])
}

func TestApplyRepoRoleNoMoreThanMatrix(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo, u8 := loadRepo1(t)
	in := map[unit.Type]perm.AccessMode{unit.TypeCode: perm.AccessModeRead}
	rows := map[string]slithub_role.Row{}
	for _, r := range slithub_role.Matrix() {
		rows[r.Key] = r
	}

	assign(t, slithub_role.ScopeRepo, 1, slithub_role.PrincipalUser, strangerID, slithub_role.KeyGuest, 0)
	_, out, err := slithub_role.ApplyRepoRole(ctx, repo, u8, perm.AccessModeRead, in)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeRead, out[unit.TypeIssues], "the Guest row reads issues")
	_, has := out[unit.TypePullRequests]
	assert.False(t, has, "no entry for pull requests: neither upstream nor the Guest row gives any")
	assert.Equal(t, perm.AccessModeRead, out[unit.TypeCode])
	for _, ru := range repo.Units {
		assert.LessOrEqual(t, out[ru.Type], max(in[ru.Type], rows[slithub_role.KeyGuest].UnitMode(ru.Type)), "unit %d", ru.Type)
	}

	assign(t, slithub_role.ScopeRepo, 1, slithub_role.PrincipalUser, strangerID, slithub_role.KeyDeveloper, 0)
	_, out, err = slithub_role.ApplyRepoRole(ctx, repo, u8, perm.AccessModeRead, in)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeWrite, out[unit.TypeCode])
	for _, ru := range repo.Units {
		assert.LessOrEqual(t, out[ru.Type], max(in[ru.Type], rows[slithub_role.KeyDeveloper].UnitMode(ru.Type)), "unit %d", ru.Type)
	}
}

func TestOrgGrantSkipsTwoFactorBlocked(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	member(t, strangerID, orgID) // X15-04 precondition: an organisation-scope row reaches members only
	member(t, 1, orgID)
	ctx := t.Context()
	r := &slithub_role.Role{Scope: slithub_role.ScopeOrg, OwnerID: orgID, Name: "x12b-mgr", BaseRole: slithub_role.KeyDeveloper}
	r.SetPermissions([]string{slithub_role.PermManageRoles, slithub_role.PermAssignRoles})
	require.NoError(t, slithub_role.CreateRole(ctx, r))
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalUser, strangerID, "", r.ID)
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalUser, 1, "", r.ID)
	for _, p := range []string{slithub_role.PermManageRoles, slithub_role.PermAssignRoles} {
		ok, err := slithub_role.HasOrgPermission(ctx, orgID, strangerID, p)
		require.NoError(t, err)
		assert.True(t, ok, p)
	}
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: orgID, Key: registry.KeyAuthOrgTwofactorRequired, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	for _, p := range []string{slithub_role.PermManageRoles, slithub_role.PermAssignRoles} {
		ok, err := slithub_role.HasOrgPermission(ctx, orgID, strangerID, p)
		require.NoError(t, err)
		assert.False(t, ok, "blocked user: %s", p)
	}
	ok, err := slithub_role.HasOrgPermission(ctx, orgID, 1, slithub_role.PermManageRoles)
	require.NoError(t, err)
	assert.True(t, ok, "a site administrator is exempt")
}

func TestResolveTeamPrincipal(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	tm := &organization.Team{OrgID: orgID, LowerName: "s29-team", Name: "s29-team", AccessMode: perm.AccessModeNone}
	require.NoError(t, db.Insert(t.Context(), tm))
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUser{OrgID: orgID, TeamID: tm.ID, UID: strangerID}))
	assign(t, slithub_role.ScopeRepo, orgRepoID, slithub_role.PrincipalTeam, tm.ID, slithub_role.KeyTriage, 0)
	p := permOf(t, orgRepoID, strangerID)
	assert.Equal(t, perm.AccessModeRead, p.UnitAccessMode(unit.TypeCode))
	assert.Equal(t, perm.AccessModeWrite, p.UnitAccessMode(unit.TypeIssues))
}

func TestApplySkipsAuditor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_userclass.SetAuditorRow(t.Context(), strangerID, true))
	assign(t, slithub_role.ScopeRepo, orgRepoID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyDeveloper, 0)
	p := permOf(t, orgRepoID, strangerID)
	assert.LessOrEqual(t, p.UnitAccessMode(unit.TypeCode), perm.AccessModeRead, "an auditor never gets a role's write")
}

func TestApplySkipsTwoFactorBlocked(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: orgID, Key: registry.KeyAuthOrgTwofactorRequired, Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	assign(t, slithub_role.ScopeRepo, orgRepoID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyDeveloper, 0)
	assert.Equal(t, perm.AccessModeNone, permOf(t, orgRepoID, strangerID).UnitAccessMode(unit.TypeCode))
}

func TestCleanerDeletesUserRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	assign(t, slithub_role.ScopeRepo, orgRepoID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyGuest, 0)
	out, err := erasure.RunCleaners(t.Context(), strangerID)
	require.NoError(t, err)
	assert.EqualValues(t, 1, out["slithub_role_assignment"])
}

func TestDeleteOrgRemovesRoles(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	mk := func(scope string, owner int64, name string) *slithub_role.Role {
		r := &slithub_role.Role{Scope: scope, OwnerID: owner, Name: name, BaseRole: slithub_role.KeyGuest}
		require.NoError(t, slithub_role.CreateRole(ctx, r))
		return r
	}
	orgRole, repoRole := mk(slithub_role.ScopeOrg, orgID, "o"), mk(slithub_role.ScopeRepo, orgRepoID, "r")
	inst, other := mk(slithub_role.ScopeInstance, 0, "i"), mk(slithub_role.ScopeOrg, 6, "x")
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalUser, strangerID, "", orgRole.ID)
	assign(t, slithub_role.ScopeRepo, orgRepoID, slithub_role.PrincipalUser, 12, "", repoRole.ID)
	require.NoError(t, slithub_role.DeleteTargetRows(ctx, slithub_role.ScopeRepo, orgRepoID))
	_, err := slithub_role.GetRole(ctx, repoRole.ID)
	require.Error(t, err)
	require.NoError(t, slithub_role.DeleteTargetRows(ctx, slithub_role.ScopeOrg, orgID))
	_, err = slithub_role.GetRole(ctx, orgRole.ID)
	require.Error(t, err)
	for _, keep := range []int64{inst.ID, other.ID} {
		_, err := slithub_role.GetRole(ctx, keep)
		require.NoError(t, err)
	}
	n, err := db.GetEngine(ctx).Count(new(slithub_role.Assignment))
	require.NoError(t, err)
	assert.Zero(t, n)
}

func TestRoleRepoCond(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	member(t, strangerID, orgID) // X15-04 precondition: an organisation-scope row reaches members only
	ctx := t.Context()
	ids := func(uid int64) []int64 {
		out := make([]int64, 0)
		require.NoError(t, db.GetEngine(ctx).Table("repository").Where(rolecond.RoleRepoCond("`repository`.id", uid)).Cols("id").Find(&out))
		return out
	}
	assign(t, slithub_role.ScopeRepo, personalRepoID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyMinimal, 0)
	assert.Empty(t, ids(strangerID), "minimal grants no read unit")
	assign(t, slithub_role.ScopeRepo, personalRepoID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyGuest, 0)
	assert.Equal(t, []int64{personalRepoID}, ids(strangerID))
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyReporter, 0)
	assert.Contains(t, ids(strangerID), int64(orgRepoID))
}

func TestPackageModeOrgRole(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	member(t, strangerID, orgID) // X15-04 precondition: an organisation-scope row reaches members only
	ctx := t.Context()
	mode := func(uid int64) perm.AccessMode {
		m, err := slithub_role.PackageMode(ctx, orgID, uid)
		require.NoError(t, err)
		return m
	}
	assert.Equal(t, perm.AccessModeNone, mode(strangerID), "no row")
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyGuest, 0)
	assert.Equal(t, perm.AccessModeNone, mode(strangerID), "guest: packages none")
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyDeveloper, 0)
	assert.Equal(t, perm.AccessModeWrite, mode(strangerID), "developer")
	require.NoError(t, slithub_userclass.SetAuditorRow(ctx, strangerID, true))
	assert.Equal(t, perm.AccessModeNone, mode(strangerID), "an auditor holder")
}

func TestOrgGrantMissingRowsEmpty(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, ids := range [][2]int64{{999999, strangerID}, {orgID, 999999}} {
		g, err := slithub_role.OrgGrant(t.Context(), ids[0], ids[1])
		require.NoError(t, err)
		assert.False(t, g.Found)
		assert.Empty(t, g.Perms)
	}
}

func TestRoleRepoCondDirGroup(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	ids := func(uid int64) []int64 {
		out := make([]int64, 0)
		require.NoError(t, db.GetEngine(ctx).Table("repository").Where(rolecond.RoleRepoCond("`repository`.id", uid)).Cols("id").Find(&out))
		return out
	}
	src := addSource(t, "dir-cond")
	mapDevs(t, src) // org 3, developer, bound to CN=Devs
	_, _, err := slithub_role.SetDirMembers(ctx, strangerID, src, []string{"cn=devs"})
	require.NoError(t, err)
	member(t, strangerID, orgID) // D-148 precondition (A-154): an organisation-scope directory-group row reaches members only
	assert.Contains(t, ids(strangerID), int64(orgRepoID), "a member of the bound directory group reaches the repository")
	assert.NotContains(t, ids(12), int64(orgRepoID), "a non-member does not")
}

// member adds an org_user row: a precondition of the tests that give a user an organisation-scope row, which
// reaches him only while he is a member (X15-04, A-154).
func member(t *testing.T, uid, orgID int64) {
	t.Helper()
	require.NoError(t, db.Insert(t.Context(), &organization.OrgUser{UID: uid, OrgID: orgID}))
}

// TestResolveIgnoresOrgRowOfNonMember: X15-04 (D-136, BR-IAM-04-016) an organisation-scope user row of a user
// who is not a member of the organisation grants nothing.
func TestResolveIgnoresOrgRowOfNonMember(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalUser, strangerID, slithub_role.KeyReporter, 0)
	reached := func() []int64 {
		out := make([]int64, 0)
		require.NoError(t, db.GetEngine(ctx).Table("repository").Where(rolecond.RoleRepoCond("`repository`.id", strangerID)).Cols("id").Find(&out))
		return out
	}
	assert.Equal(t, perm.AccessModeNone, permOf(t, orgRepoID, strangerID).UnitAccessMode(unit.TypeCode))
	assert.NotContains(t, reached(), int64(orgRepoID))
	g, err := slithub_role.OrgGrant(ctx, orgID, strangerID)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeNone, g.UnitMode(unit.TypeCode))

	member(t, strangerID, orgID)
	assert.Equal(t, perm.AccessModeRead, permOf(t, orgRepoID, strangerID).UnitAccessMode(unit.TypeCode))
	assert.Contains(t, reached(), int64(orgRepoID))
	g, err = slithub_role.OrgGrant(ctx, orgID, strangerID)
	require.NoError(t, err)
	assert.Equal(t, perm.AccessModeRead, g.UnitMode(unit.TypeCode))
}

// TestDirGroupOrgRowIgnoredForNonMember: D-148 an organisation-scope directory-group row reaches only members of the
// organisation; a repository-scope directory-group row reaches every member of the directory group.
func TestDirGroupOrgRowIgnoredForNonMember(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	src := addSource(t, "dir-d148")
	g, err := slithub_role.GetOrCreateDirGroup(ctx, src, "CN=Readers", 1)
	require.NoError(t, err)
	assign(t, slithub_role.ScopeOrg, orgID, slithub_role.PrincipalDirGroup, g.ID, slithub_role.KeyReporter, 0)
	_, _, err = slithub_role.SetDirMembers(ctx, strangerID, src, []string{"cn=readers"})
	require.NoError(t, err)
	reached := func() []int64 {
		out := make([]int64, 0)
		require.NoError(t, db.GetEngine(ctx).Table("repository").Where(rolecond.RoleRepoCond("`repository`.id", strangerID)).Cols("id").Find(&out))
		return out
	}
	gr, err := slithub_role.OrgGrant(ctx, orgID, strangerID)
	require.NoError(t, err)
	assert.False(t, gr.Found, "no org_user row: the organisation-scope row grants nothing")
	assert.NotContains(t, reached(), int64(orgRepoID))

	member(t, strangerID, orgID)
	gr, err = slithub_role.OrgGrant(ctx, orgID, strangerID)
	require.NoError(t, err)
	assert.True(t, gr.Found, "a member gets the row")
	assert.Contains(t, reached(), int64(orgRepoID))

	_, err = db.GetEngine(ctx).Where("uid = ? AND org_id = ?", strangerID, orgID).Delete(new(organization.OrgUser))
	require.NoError(t, err)
	assign(t, slithub_role.ScopeRepo, orgRepoID, slithub_role.PrincipalDirGroup, g.ID, slithub_role.KeyReporter, 0)
	assert.Contains(t, reached(), int64(orgRepoID), "a repository-scope directory-group row applies without membership")
}
