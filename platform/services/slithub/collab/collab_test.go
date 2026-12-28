// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"context"
	"errors"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_team_model "gitea.dev/models/slithub/team"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	org_service "gitea.dev/services/org"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// org 3: owner user 2 (Owners team 1), team 2 with members 2 and 4, member 28; user 5 is no member.
func prepare(t *testing.T) (owner, member, outsider *user_model.User, org *organization.Organization) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}),
		unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5}), unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
}

func ruleOf(t *testing.T, err error) string {
	t.Helper()
	var re *RuleError
	require.True(t, errors.As(err, &re), "%v", err)
	return re.Rule
}

func events(t *testing.T, action audit_model.Action) int64 {
	n, err := db.GetEngine(t.Context()).Where("action = ?", string(action)).Count(new(audit_model.Event))
	require.NoError(t, err)
	return n
}

func newTeam(t *testing.T, name string, units bool) *organization.Team {
	return newOrgTeam(t, 3, name, units)
}

func newOrgTeam(t *testing.T, orgID int64, name string, units bool) *organization.Team {
	tm := &organization.Team{OrgID: orgID, Name: name, AccessMode: perm.AccessModeRead}
	if units {
		tm.AccessMode = perm.AccessModeNone
		for _, u := range []unit.Type{unit.TypeCode, unit.TypeIssues, unit.TypePullRequests} {
			tm.Units = append(tm.Units, &organization.TeamUnit{OrgID: orgID, Type: u, AccessMode: perm.AccessModeRead})
		}
	}
	require.NoError(t, org_service.NewTeam(t.Context(), tm))
	return tm
}

func TestCheckTeamCreate(t *testing.T) {
	owner, member, outsider, org := prepare(t)
	ctx := t.Context()
	form := &api.CreateTeamOption{Name: "s14-new"}
	assert.Equal(t, registry.KeyTeamsCreation, ruleOf(t, CheckTeamCreate(ctx, member, org, form)))
	require.NoError(t, CheckTeamCreate(ctx, owner, org, form))

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyTeamsCreation, Value: registry.TeamsCreationMembers}})
	require.NoError(t, CheckTeamCreate(ctx, member, org, form))
	tm := &organization.Team{OrgID: 3, Name: form.Name, AccessMode: perm.AccessModeRead}
	require.NoError(t, org_service.NewTeam(ctx, tm))
	require.NoError(t, afterTeamCreate(ctx, member, tm))
	in, err := organization.IsTeamMember(ctx, 3, tm.ID, member.ID)
	require.NoError(t, err)
	assert.True(t, in)
	ok, err := slithub_team_model.IsMaintainer(ctx, tm.ID, member.ID)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.EqualValues(t, 1, events(t, ActionTeamMaintainerAdd))

	err = CheckTeamCreate(ctx, member, org, &api.CreateTeamOption{Name: "x", IncludesAllRepositories: true})
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	for _, f := range []*api.CreateTeamOption{
		{Name: "x", Permission: "admin"},
		{Name: "x", Permission: "write", Units: []string{"repo.packages"}},
		{Name: "x", UnitsMap: map[string]string{"repo.code": "read", "repo.packages": "write"}},
	} {
		err = CheckTeamCreate(ctx, member, org, f)
		assert.ErrorIs(t, err, util.ErrPermissionDenied)
		assert.Equal(t, registry.KeyTeamsCreation, ruleOf(t, err))
	}
	require.NoError(t, CheckTeamCreate(ctx, member, org, &api.CreateTeamOption{Name: "x", Permission: "read", Units: []string{"repo.packages"}}))
	require.NoError(t, CheckTeamCreate(ctx, member, org, &api.CreateTeamOption{Name: "x", UnitsMap: map[string]string{"repo.packages": "read"}}))
	require.NoError(t, CheckTeamCreate(ctx, owner, org, &api.CreateTeamOption{Name: "x", Permission: "admin"}))
	assert.Error(t, CheckTeamCreate(ctx, outsider, org, form))
}

func TestCheckTeamEditMaintainerScope(t *testing.T) {
	owner, member, _, _ := prepare(t)
	ctx := t.Context()
	tm := newTeam(t, "s14-units", true)
	require.NoError(t, org_service.AddTeamMember(ctx, tm, member))
	require.NoError(t, SetMaintainers(ctx, owner, tm, []*user_model.User{member}, true))
	before := tm.GetUnitsMap()

	form := &api.EditTeamOption{Name: "s14-renamed", Permission: "read"}
	require.NoError(t, CheckTeamEdit(ctx, member, tm, form))
	assert.Empty(t, form.Permission)
	assert.Nil(t, form.Units)
	assert.Nil(t, form.UnitsMap)
	tm.Name = form.Name
	require.NoError(t, org_service.UpdateTeam(ctx, tm, false, false))
	got := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: tm.ID})
	require.NoError(t, got.LoadUnits(ctx))
	assert.Equal(t, before, got.GetUnitsMap())

	yes := true
	for _, f := range []*api.EditTeamOption{
		{Name: "a", Permission: "write"},
		{Name: "a", UnitsMap: map[string]string{"repo.code": "read"}},
		{Name: "a", IncludesAllRepositories: &yes},
	} {
		assert.Equal(t, "maintainer_scope", ruleOf(t, CheckTeamEdit(ctx, member, got, f)))
	}
	f := &api.EditTeamOption{Permission: "write"}
	require.NoError(t, CheckTeamEdit(ctx, owner, got, f))
	assert.EqualValues(t, "write", f.Permission)
}

func TestCheckTeamMemberChangeMemberOnly(t *testing.T) {
	owner, member, outsider, _ := prepare(t)
	ctx := t.Context()
	tm := newTeam(t, "s14-m", false)
	require.NoError(t, org_service.AddTeamMember(ctx, tm, member))
	assert.Equal(t, "maintainer", ruleOf(t, CheckTeamMemberChange(ctx, member, tm, outsider, true)))
	require.NoError(t, SetMaintainers(ctx, owner, tm, []*user_model.User{member}, true))
	assert.Equal(t, "member", ruleOf(t, CheckTeamMemberChange(ctx, member, tm, outsider, true)))
	user28 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 28})
	require.NoError(t, CheckTeamMemberChange(ctx, member, tm, user28, true))
	assert.Error(t, CheckTeamMemberChange(ctx, outsider, tm, user28, true))
}

func TestCheckOwnerSelfChange(t *testing.T) {
	owner, member, _, _ := prepare(t)
	ctx := t.Context()
	owners, err := organization.GetOwnerTeam(ctx, 3)
	require.NoError(t, err)
	assert.Equal(t, "owner_self_role", ruleOf(t, CheckOwnerSelfChange(ctx, owner, 3, owners, owner)))
	assert.Equal(t, "owner_self_role", ruleOf(t, CheckOwnerSelfChange(ctx, owner, 3, nil, owner)))
	require.NoError(t, CheckOwnerSelfChange(ctx, owner, 3, owners, member))
	require.NoError(t, CheckOwnerSelfChange(ctx, member, 3, nil, member))
	t2 := unittest.AssertExistsAndLoadBean(t, &organization.Team{ID: 2})
	require.NoError(t, CheckOwnerSelfChange(ctx, owner, 3, t2, owner))
}

func TestSetParentRefusesCycleAndOwners(t *testing.T) {
	owner, member, _, _ := prepare(t)
	ctx := t.Context()
	a, b := newTeam(t, "s14-pa", false), newTeam(t, "s14-pb", false)
	owners, err := organization.GetOwnerTeam(ctx, 3)
	require.NoError(t, err)
	_, err = SetParent(ctx, owner, b, a.ID)
	require.NoError(t, err)
	_, err = SetParent(ctx, owner, a, b.ID)
	assert.Equal(t, "parent_cycle", ruleOf(t, err))
	_, err = SetParent(ctx, owner, a, a.ID)
	assert.Equal(t, "parent_cycle", ruleOf(t, err))
	_, err = SetParent(ctx, owner, a, owners.ID)
	assert.Equal(t, "owner_team", ruleOf(t, err))
	_, err = SetParent(ctx, owner, owners, a.ID)
	assert.Equal(t, "owner_team", ruleOf(t, err))
	_, err = SetParent(ctx, owner, a, 3) // team 3 is in org 6
	assert.Equal(t, "parent_org", ruleOf(t, err))
	_, err = SetParent(ctx, member, a, 0)
	assert.Equal(t, "parent", ruleOf(t, err))
	assert.EqualValues(t, 1, events(t, ActionTeamParentSet))
}

func TestPreviewParentWritesNothing(t *testing.T) {
	owner, _, _, _ := prepare(t)
	ctx := t.Context()
	parent := newTeam(t, "s14-ppa", false)
	parent.IncludesAllRepositories, parent.AccessMode = true, perm.AccessModeWrite
	require.NoError(t, org_service.UpdateTeam(ctx, parent, true, true))
	child := newTeam(t, "s14-pch", false)
	res, err := PreviewParent(ctx, owner, child, parent.ID)
	require.NoError(t, err)
	assert.False(t, res.Applied)
	require.NotEmpty(t, res.Changes)
	assert.Equal(t, AllRepos, res.Changes[0].Repo)
	assert.Equal(t, "write", res.Changes[0].After)
	parents, err := slithub_team_model.OrgParents(ctx, 3)
	require.NoError(t, err)
	assert.Empty(t, parents)
	assert.EqualValues(t, 0, events(t, ActionTeamParentSet))
}

// TestPreviewParentLeavesOutPendingRepos (BR-REPO-01-027): the access preview names a repository of the parent team
// only while it is live; one pending deletion is left out, a live control stays.
func TestPreviewParentLeavesOutPendingRepos(t *testing.T) {
	owner, _, _, _ := prepare(t)
	ctx := t.Context()
	parent := newTeam(t, "s14-ppp", false)
	parent.AccessMode = perm.AccessModeWrite
	require.NoError(t, org_service.UpdateTeam(ctx, parent, true, true))
	child := newTeam(t, "s14-ppc", false)
	pending := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	live := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 5})
	require.Equal(t, int64(3), live.OwnerID)
	for _, r := range []*repo_model.Repository{pending, live} {
		require.NoError(t, db.Insert(ctx, &organization.TeamRepo{OrgID: 3, TeamID: parent.ID, RepoID: r.ID}))
	}
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: pending.ID, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))

	names := func(res *api.SlithubTeamAccessChange) (out []string) {
		for _, c := range res.Changes {
			out = append(out, c.Repo)
		}
		return out
	}
	res, err := PreviewParent(ctx, owner, child, parent.ID)
	require.NoError(t, err)
	assert.Contains(t, names(res), live.Name)
	assert.NotContains(t, names(res), pending.Name)
	res, err = SetParent(ctx, owner, child, parent.ID)
	require.NoError(t, err)
	assert.Contains(t, names(res), live.Name)
	assert.NotContains(t, names(res), pending.Name)
}

func TestPromoteOwnersAllOrNothing(t *testing.T) {
	owner, member, outsider, org := prepare(t)
	ctx := t.Context()
	assert.Equal(t, "member", ruleOf(t, PromoteOwners(ctx, owner, org, []*user_model.User{member, outsider})))
	ok, err := organization.IsOrganizationOwner(ctx, 3, member.ID)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, "owner", ruleOf(t, PromoteOwners(ctx, member, org, []*user_model.User{member})))
	assert.Equal(t, "usernames", ruleOf(t, PromoteOwners(ctx, owner, org, nil)))
	user28 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 28})
	require.NoError(t, PromoteOwners(ctx, owner, org, []*user_model.User{member, user28}))
	for _, u := range []int64{member.ID, user28.ID} {
		ok, err := organization.IsOrganizationOwner(ctx, 3, u)
		require.NoError(t, err)
		assert.True(t, ok)
	}
	assert.EqualValues(t, 1, events(t, ActionOrgOwnersPromote))
}

func TestAllRepoRoleAudited(t *testing.T) {
	owner, member, outsider, org := prepare(t)
	ctx := t.Context()
	_, err := SetAllRepoRole(ctx, member, org, member, "write")
	assert.Equal(t, "owner", ruleOf(t, err))
	_, err = SetAllRepoRole(ctx, owner, org, outsider, "write")
	assert.Equal(t, "member", ruleOf(t, err))
	_, err = SetAllRepoRole(ctx, owner, org, member, "owner")
	assert.Equal(t, "permission", ruleOf(t, err))
	res, err := SetAllRepoRole(ctx, owner, org, member, "write")
	require.NoError(t, err)
	assert.Equal(t, "write", res.Permission)
	list, total, err := ListAllRepoRoles(ctx, owner, org, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Len(t, list, 1)
	require.NoError(t, RemoveAllRepoRole(ctx, owner, org, member))
	assert.Error(t, RemoveAllRepoRole(ctx, owner, org, member))
	assert.EqualValues(t, 1, events(t, ActionOrgRepoRoleSet))
	assert.EqualValues(t, 1, events(t, ActionOrgRepoRoleRemove))
}

func TestAccessListSources(t *testing.T) {
	owner, member, _, _ := prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	child := newTeam(t, "s14-alc", false)
	user28 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 28})
	require.NoError(t, org_service.AddTeamMember(ctx, child, user28))
	_, err := SetParent(ctx, owner, child, 2)
	require.NoError(t, err)
	list, total, err := AccessList(ctx, owner, repo, db.ListOptions{ListAll: true})
	require.NoError(t, err)
	assert.EqualValues(t, len(list), total)
	kinds := map[int64][]string{}
	for _, e := range list {
		for _, s := range e.Sources {
			kinds[e.User.ID] = append(kinds[e.User.ID], s.Kind)
		}
	}
	assert.Contains(t, kinds[owner.ID], SourceOwner)
	assert.Contains(t, kinds[member.ID], SourceTeam)
	assert.Contains(t, kinds[user28.ID], SourceParentTeam)
	_, _, err = AccessList(ctx, member, repo, db.ListOptions{ListAll: true})
	assert.Equal(t, "admin", ruleOf(t, err))
}

func TestSetParentAudited(t *testing.T) {
	owner, _, _, _ := prepare(t)
	ctx := t.Context()
	a, b := newTeam(t, "s14-aa", false), newTeam(t, "s14-ab", false)
	_, err := SetParent(ctx, owner, b, a.ID)
	require.NoError(t, err)
	_, err = SetParent(ctx, owner, b, 0)
	require.NoError(t, err)
	var es []*audit_model.Event
	require.NoError(t, db.GetEngine(ctx).Where("action = ?", string(ActionTeamParentSet)).OrderBy("id").Find(&es))
	require.Len(t, es, 2)
	for i, want := range [][2]float64{{0, float64(a.ID)}, {float64(a.ID), 0}} {
		assert.Equal(t, owner.ID, es[i].ActorID)
		assert.EqualValues(t, 3, es[i].ScopeID)
		md := audit_model.DecodeMetadata(es[i].Metadata)
		before, after := md["before"].(map[string]any), md["after"].(map[string]any)
		assert.InDelta(t, float64(b.ID), before["team_id"], 0)
		assert.InDelta(t, want[0], before["parent_id"], 0)
		assert.InDelta(t, want[1], after["parent_id"], 0)
	}
}

// Two organisations: org 3 (owner 2, members 4 and 28) and org 17 (owner 18, member 20, restricted 29).
func scopedUsers(t *testing.T) (owner2, member2, restricted, user28 *user_model.User, org2 *organization.Organization) {
	u := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	return u(18), u(20), u(29), u(28), unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 17})
}

func userIDs(us []*user_model.User) []int64 {
	ids := make([]int64, 0, len(us))
	for _, u := range us {
		ids = append(ids, u.ID)
	}
	return ids
}

func TestListMaintainersScoped(t *testing.T) {
	owner, member, _, _ := prepare(t)
	owner2, member2, restricted, user28, _ := scopedUsers(t)
	require.True(t, restricted.IsRestricted)
	ctx := t.Context()
	a, b := newOrgTeam(t, 3, "s14-lma", false), newOrgTeam(t, 17, "s14-lmb", false)
	for _, u := range []*user_model.User{member, user28} {
		require.NoError(t, org_service.AddTeamMember(ctx, a, u))
	}
	for _, u := range []*user_model.User{member2, restricted} {
		require.NoError(t, org_service.AddTeamMember(ctx, b, u))
	}
	require.NoError(t, SetMaintainers(ctx, owner, a, []*user_model.User{member, user28}, true))
	require.NoError(t, SetMaintainers(ctx, owner2, b, []*user_model.User{member2}, true))
	assert.Equal(t, "team_member", ruleOf(t, SetMaintainers(ctx, owner, a, []*user_model.User{restricted}, true)))

	var paged []int64
	for page := 1; page <= 2; page++ {
		list, total, err := ListMaintainers(ctx, owner, a, db.ListOptions{Page: page, PageSize: 1})
		require.NoError(t, err)
		assert.EqualValues(t, 2, total)
		require.Len(t, list, 1)
		paged = append(paged, list[0].ID)
	}
	assert.ElementsMatch(t, []int64{member.ID, user28.ID}, paged)
	list, total, err := ListMaintainers(ctx, owner2, b, db.ListOptions{ListAll: true})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Equal(t, []int64{member2.ID}, userIDs(list))

	for _, c := range []struct {
		doer *user_model.User
		team *organization.Team
	}{{member2, a}, {owner2, a}, {member, b}, {restricted, a}} {
		_, _, err := ListMaintainers(ctx, c.doer, c.team, db.ListOptions{ListAll: true})
		assert.ErrorIs(t, err, util.ErrNotExist, "user %d team %d", c.doer.ID, c.team.ID)
	}
}

func TestListAllRepoRolesScoped(t *testing.T) {
	owner, member, _, org := prepare(t)
	owner2, member2, restricted, user28, org2 := scopedUsers(t)
	ctx := t.Context()
	for _, c := range []struct {
		doer, target *user_model.User
		org          *organization.Organization
		mode         string
	}{{owner, member, org, "write"}, {owner, user28, org, "read"}, {owner2, member2, org2, "admin"}} {
		_, err := SetAllRepoRole(ctx, c.doer, c.org, c.target, c.mode)
		require.NoError(t, err)
	}
	_, err := SetAllRepoRole(ctx, owner2, org2, restricted, "read")
	assert.Equal(t, "restricted", ruleOf(t, err))

	var paged []int64
	for page := 1; page <= 2; page++ {
		list, total, err := ListAllRepoRoles(ctx, owner, org, db.ListOptions{Page: page, PageSize: 1})
		require.NoError(t, err)
		assert.EqualValues(t, 2, total)
		require.Len(t, list, 1)
		paged = append(paged, list[0].User.ID)
	}
	assert.ElementsMatch(t, []int64{member.ID, user28.ID}, paged)
	list, total, err := ListAllRepoRoles(ctx, owner2, org2, db.ListOptions{ListAll: true})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	require.Len(t, list, 1)
	assert.Equal(t, member2.ID, list[0].User.ID)
	assert.Equal(t, "admin", list[0].Permission)

	// org 3 is public, so its existence is known: owners of another organisation and members get 403 rule owner.
	for _, doer := range []*user_model.User{owner2, member2} {
		_, _, err := ListAllRepoRoles(ctx, doer, org, db.ListOptions{ListAll: true})
		assert.ErrorIs(t, err, util.ErrPermissionDenied)
		assert.Equal(t, "owner", ruleOf(t, err))
	}
	// The restricted account sees the public org 3 (organization.HasOrgOrUserVisible) and is refused as a non-owner.
	for _, c := range []struct {
		doer *user_model.User
		org  *organization.Organization
	}{{owner, org2}, {restricted, org}, {restricted, org2}} {
		_, _, err = ListAllRepoRoles(ctx, c.doer, c.org, db.ListOptions{ListAll: true})
		assert.Equal(t, "owner", ruleOf(t, err))
	}
}

func TestAccessListScoped(t *testing.T) {
	owner, member, _, org := prepare(t)
	owner2, member2, restricted, user28, org2 := scopedUsers(t)
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 17, Key: registry.KeyOrgBasePermission, Value: "read"}})
	_, err := SetAllRepoRole(ctx, owner, org, user28, "read")
	require.NoError(t, err)
	_, err = SetAllRepoRole(ctx, owner2, org2, member2, "write")
	require.NoError(t, err)
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})  // private, org 3
	repo2 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 23}) // public, org 17, only its Owners team

	entryIDs := func(es []*api.SlithubAccessEntry) []int64 {
		ids := make([]int64, 0, len(es))
		for _, e := range es {
			ids = append(ids, e.User.ID)
		}
		return ids
	}
	all1, total1, err := AccessList(ctx, owner, repo1, db.ListOptions{ListAll: true})
	require.NoError(t, err)
	ids1 := entryIDs(all1)
	assert.EqualValues(t, len(ids1), total1)
	assert.Subset(t, ids1, []int64{owner.ID, member.ID, user28.ID})
	for _, id := range []int64{owner2.ID, member2.ID, restricted.ID} {
		assert.NotContains(t, ids1, id)
	}
	var paged []int64
	for page := 1; page <= int(total1); page++ {
		list, total, err := AccessList(ctx, owner, repo1, db.ListOptions{Page: page, PageSize: 1})
		require.NoError(t, err)
		assert.Equal(t, total1, total)
		require.Len(t, list, 1)
		paged = append(paged, list[0].User.ID)
	}
	assert.Equal(t, ids1, paged)

	all2, total2, err := AccessList(ctx, owner2, repo2, db.ListOptions{ListAll: true})
	require.NoError(t, err)
	ids2 := entryIDs(all2)
	assert.EqualValues(t, len(ids2), total2)
	assert.Subset(t, ids2, []int64{owner2.ID, member2.ID})
	for _, id := range []int64{member.ID, user28.ID, restricted.ID} {
		assert.NotContains(t, ids2, id)
	}

	for _, doer := range []*user_model.User{member2, owner2, restricted} {
		_, _, err := AccessList(ctx, doer, repo1, db.ListOptions{ListAll: true})
		assert.ErrorIs(t, err, util.ErrNotExist, "user %d", doer.ID)
	}
	_, _, err = AccessList(ctx, owner, repo2, db.ListOptions{ListAll: true})
	assert.Equal(t, "admin", ruleOf(t, err))
}

// X8-07: the refusals of a team edit, a member change and a parent change name the rule, never the team.
func TestTeamRefusalHidesPrivateTeamName(t *testing.T) {
	owner, member, outsider, _ := prepare(t)
	ctx := t.Context()
	tm := &organization.Team{OrgID: 3, Name: "secret-x", AccessMode: perm.AccessModeRead, Visibility: api.VisibleTypePrivate}
	require.NoError(t, org_service.NewTeam(ctx, tm))

	errs := []error{
		CheckTeamEdit(ctx, member, tm, &api.EditTeamOption{Name: "secret-x"}),
		CheckTeamMemberChange(ctx, member, tm, outsider, true),
		SetMaintainers(ctx, owner, tm, []*user_model.User{outsider}, true),
	}
	_, err := SetParent(ctx, member, tm, 0)
	errs = append(errs, err)
	for _, err := range errs {
		require.Error(t, err)
		assert.NotEmpty(t, ruleOf(t, err))
		assert.NotContains(t, err.Error(), "secret-x")
	}
}

// X8-22: a failed creator-row write leaves no team. No enclosing test transaction: a nested db.WithTx joins and
// closes the caller's session on error.
func TestCreateTeamRollsBackOnCreatorRowFailure(t *testing.T) {
	_, member, _, _ := prepare(t)
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Exec("ALTER TABLE slithub_team_maintainer RENAME TO slithub_team_maintainer_off")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.GetEngine(context.Background()).Exec("ALTER TABLE slithub_team_maintainer_off RENAME TO slithub_team_maintainer")
		assert.NoError(t, err)
	})

	// (1) the unfixed sequence: the team outlives the failed creator-row write.
	teamA := &organization.Team{OrgID: 3, Name: "x8-a", AccessMode: perm.AccessModeRead}
	require.NoError(t, org_service.NewTeam(ctx, teamA))
	require.Error(t, afterTeamCreate(ctx, member, teamA))
	_, err = organization.GetTeam(ctx, 3, "x8-a")
	require.NoError(t, err)

	// (2) CreateTeam rolls the team back.
	teamB := &organization.Team{OrgID: 3, Name: "x8-b", AccessMode: perm.AccessModeRead}
	require.Error(t, CreateTeam(ctx, member, teamB))
	_, err = organization.GetTeam(ctx, 3, "x8-b")
	assert.True(t, organization.IsErrTeamNotExist(err), "%v", err)
}
