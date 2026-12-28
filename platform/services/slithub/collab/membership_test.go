// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab

import (
	"errors"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	org_service "gitea.dev/services/org"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// s21Tree: rootOwner owns root; childOwner created child, registered as a subgroup of root. rootOwner is an
// inherited owner of child with no row there.
type s21Tree struct {
	rootOwner, childOwner *user_model.User
	root, child           *organization.Organization
}

func newS21Tree(t *testing.T, childVis structs.VisibleType) s21Tree {
	prepare(t)
	tr := s21Tree{rootOwner: s21User(t, "s21-root-owner"), childOwner: s21User(t, "s21-child-owner")}
	tr.root = s21Org(t, tr.rootOwner, "s21-root")
	tr.child = s21Org(t, tr.childOwner, "s21-child")
	if childVis != structs.VisibleTypePublic {
		tr.child.Visibility = childVis
		_, err := db.GetEngine(t.Context()).ID(tr.child.ID).Cols("visibility").Update(tr.child.AsUser())
		require.NoError(t, err)
	}
	grouptree.Replace([]grouptree.Node{{OrgID: tr.child.ID, ParentID: tr.root.ID, Segment: "child", Depth: 2}}, map[int64]string{tr.root.ID: tr.root.Name}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	return tr
}

func isKind(err, kind error) bool { return errors.Is(err, kind) }

func TestAddGroupMemberLowerRoleRefused(t *testing.T) {
	tr := newS21Tree(t, structs.VisibleTypePublic)
	ctx := t.Context()
	_, err := AddGroupMember(ctx, tr.childOwner, tr.child, tr.rootOwner, RoleMember)
	require.Error(t, err)
	assert.True(t, isKind(err, util.ErrAlreadyExist), "409: %v", err)
	assert.Equal(t, "higher_role", ruleOf(t, err))
	member, err := organization.IsOrganizationMember(ctx, tr.child.ID, tr.rootOwner.ID)
	require.NoError(t, err)
	assert.False(t, member, "no row written")
	assert.Zero(t, events(t, ActionGroupMemberAdd))
}

// BR-ORG-01-028 #1 on the S21 add path: the web route and REST both reach AddGroupMember, so the guard sits there.
func TestAddGroupMemberPendingDeletionRefused(t *testing.T) {
	tr := newS21Tree(t, structs.VisibleTypePublic)
	ctx := t.Context()
	grouptree.SetPending([]int64{tr.root.ID}) // the parent pending deletion makes the child read-only too
	t.Cleanup(func() { grouptree.SetPending(nil) })
	a := s21User(t, "s21-pending-a")
	for _, role := range []string{RoleOwner, RoleMember} {
		_, err := AddGroupMember(ctx, tr.rootOwner, tr.child, a, role)
		require.Error(t, err)
		assert.True(t, isKind(err, util.ErrAlreadyExist), "409: %v", err)
		assert.Equal(t, "pending_deletion", ruleOf(t, err))
	}
	member, err := organization.IsOrganizationMember(ctx, tr.child.ID, a.ID)
	require.NoError(t, err)
	assert.False(t, member, "no row written")
	assert.Zero(t, events(t, ActionGroupMemberAdd))
}

func TestAddGroupMemberAudited(t *testing.T) {
	tr := newS21Tree(t, structs.VisibleTypePublic)
	ctx := t.Context()
	a, b := s21User(t, "s21-a"), s21User(t, "s21-b")

	res, err := AddGroupMember(ctx, tr.rootOwner, tr.child, a, RoleOwner) // an inherited owner adds
	require.NoError(t, err)
	assert.Equal(t, RoleOwner, res.Role)
	assert.Equal(t, SourceDirect, res.Source)
	assert.Equal(t, "s21-root/child", res.SourceGroup)
	assert.True(t, isOrgOwner(t, tr.child.ID, a.ID))
	assert.EqualValues(t, 1, events(t, ActionGroupMemberAdd))

	res, err = AddGroupMember(ctx, tr.rootOwner, tr.child, b, RoleMember)
	require.NoError(t, err)
	assert.Equal(t, RoleMember, res.Role)
	member, err := organization.IsOrganizationMember(ctx, tr.child.ID, b.ID)
	require.NoError(t, err)
	assert.True(t, member)
	assert.False(t, isOrgOwner(t, tr.child.ID, b.ID))
	assert.EqualValues(t, 2, events(t, ActionGroupMemberAdd))

	inactive := s21User(t, "s21-inactive")
	inactive.IsActive = false
	prohibited := s21User(t, "s21-prohibited")
	prohibited.ProhibitLogin = true
	for _, u := range []*user_model.User{inactive, prohibited} {
		_, err = AddGroupMember(ctx, tr.rootOwner, tr.child, u, RoleMember)
		assert.True(t, isKind(err, util.ErrUnprocessableContent), "422: %v", err)
		assert.Equal(t, "user", ruleOf(t, err))
		member, err := organization.IsOrganizationMember(ctx, tr.child.ID, u.ID)
		require.NoError(t, err)
		assert.False(t, member)
	}
	_, err = AddGroupMember(ctx, tr.rootOwner, tr.child, a, "reporter")
	assert.Equal(t, "role", ruleOf(t, err))
	assert.EqualValues(t, 2, events(t, ActionGroupMemberAdd), "refusals write nothing")
}

func TestCanAddGroupMember(t *testing.T) {
	tr := newS21Tree(t, structs.VisibleTypePublic)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	stranger := s21User(t, "s21-stranger")
	hidden := s21Org(t, tr.childOwner, "s21-hidden")
	hidden.Visibility = structs.VisibleTypePrivate
	_, err := db.GetEngine(ctx).ID(hidden.ID).Cols("visibility").Update(hidden.AsUser())
	require.NoError(t, err)

	assert.True(t, isKind(CanAddGroupMember(ctx, stranger, hidden), util.ErrNotExist), "invisible private group")
	err = CanAddGroupMember(ctx, stranger, tr.child)
	assert.True(t, isKind(err, util.ErrPermissionDenied), "visible group, not an owner: %v", err)
	assert.Equal(t, "owner", ruleOf(t, err))
	require.NoError(t, CanAddGroupMember(ctx, tr.rootOwner, tr.child), "inherited owner")
	require.NoError(t, CanAddGroupMember(ctx, admin, tr.child), "site administrator")
}

func TestListGroupMembershipsPermission(t *testing.T) {
	tr := newS21Tree(t, structs.VisibleTypeLimited) // limited: signed-in accounts see it, restricted ones do not
	ctx := t.Context()
	stranger, inherited := s21User(t, "s21-stranger"), s21User(t, "s21-inherited")
	require.NoError(t, organization.AddOrgUser(ctx, tr.root.ID, inherited.ID))
	other := s21Org(t, stranger, "s21-other")
	restricted := s21User(t, "s21-restricted")
	restricted.IsRestricted = true
	_, err := db.GetEngine(ctx).ID(restricted.ID).Cols("is_restricted").Update(restricted)
	require.NoError(t, err)
	require.NoError(t, organization.AddOrgUser(ctx, other.ID, restricted.ID))
	hidden := s21Org(t, tr.childOwner, "s21-hidden")
	hidden.Visibility = structs.VisibleTypePrivate
	_, err = db.GetEngine(ctx).ID(hidden.ID).Cols("visibility").Update(hidden.AsUser())
	require.NoError(t, err)

	_, _, err = ListGroupMemberships(ctx, stranger, tr.child, db.ListOptions{})
	assert.True(t, isKind(err, util.ErrPermissionDenied), "non-member: %v", err)
	_, _, err = ListGroupMemberships(ctx, stranger, hidden, db.ListOptions{})
	assert.True(t, isKind(err, util.ErrNotExist), "invisible private group: %v", err)
	_, _, err = ListGroupMemberships(ctx, restricted, tr.child, db.ListOptions{})
	assert.True(t, isKind(err, util.ErrNotExist), "restricted user of another organisation: %v", err)

	rows, total, err := ListGroupMemberships(ctx, inherited, tr.child, db.ListOptions{})
	require.NoError(t, err, "inherited member of the parent")
	assert.EqualValues(t, 3, total)
	got := map[string]string{}
	for _, r := range rows {
		got[r.User.UserName+"/"+r.Source] = r.Role + "@" + r.SourceGroup
	}
	assert.Equal(t, map[string]string{
		"s21-child-owner/direct":   "owner@s21-root/child",
		"s21-inherited/inherited":  "member@s21-root",
		"s21-root-owner/inherited": "owner@s21-root",
	}, got)
}

func TestInheritedRepoAccessNonOwner(t *testing.T) {
	tr := newS21Tree(t, structs.VisibleTypePublic)
	ctx := t.Context()
	repo := &repo_model.Repository{OwnerID: tr.child.ID, OwnerName: tr.child.Name, Name: "s21-private", LowerName: "s21-private", IsPrivate: true}
	require.NoError(t, db.Insert(ctx, repo))
	require.NoError(t, db.Insert(ctx, &repo_model.RepoUnit{RepoID: repo.ID, Type: unit.TypeCode}))

	team := func(name string, all bool) *organization.Team {
		tm := &organization.Team{OrgID: tr.root.ID, Name: name, AccessMode: perm.AccessModeNone, IncludesAllRepositories: all,
			Units: []*organization.TeamUnit{{OrgID: tr.root.ID, Type: unit.TypeCode, AccessMode: perm.AccessModeRead}}}
		require.NoError(t, org_service.NewTeam(ctx, tm))
		return tm
	}
	allRepos, someRepos := team("s21-all", true), team("s21-some", false)
	reader, plain, restricted := s21User(t, "s21-reader"), s21User(t, "s21-plain"), s21User(t, "s21-restricted")
	restricted.IsRestricted = true
	_, err := db.GetEngine(ctx).ID(restricted.ID).Cols("is_restricted").Update(restricted)
	require.NoError(t, err)
	require.NoError(t, org_service.AddTeamMember(ctx, allRepos, reader))
	require.NoError(t, org_service.AddTeamMember(ctx, someRepos, plain))
	require.NoError(t, org_service.AddTeamMember(ctx, allRepos, restricted))

	mode := func(u *user_model.User) perm.AccessMode {
		p, err := access_model.GetIndividualUserRepoPermission(ctx, repo, u)
		require.NoError(t, err)
		return p.UnitAccessMode(unit.TypeCode)
	}
	assert.Equal(t, perm.AccessModeRead, mode(reader), "all-repository read team of the root reads a private child repository")
	assert.Equal(t, perm.AccessModeNone, mode(plain), "a root team without all repositories gives nothing")
	assert.Equal(t, perm.AccessModeNone, mode(restricted), "restricted accounts inherit nothing")
}

// TestAddGroupMemberSameRoleNoOp: adding a direct member with the role they hold writes nothing (X10-21).
func TestAddGroupMemberSameRoleNoOp(t *testing.T) {
	tr := newS21Tree(t, structs.VisibleTypePublic)
	ctx := t.Context()
	a := s21User(t, "s21-same")
	_, err := AddGroupMember(ctx, tr.rootOwner, tr.child, a, RoleMember)
	require.NoError(t, err)
	assert.EqualValues(t, 1, events(t, ActionGroupMemberAdd))
	res, err := AddGroupMember(ctx, tr.rootOwner, tr.child, a, RoleMember)
	require.NoError(t, err)
	assert.Equal(t, RoleMember, res.Role)
	assert.EqualValues(t, 1, events(t, ActionGroupMemberAdd), "no second event")
}

// TestListMembershipsParentOwnerInherited: BR-ORG-02-012 #5 a parent owner who did not create the subgroup has owner
// access there, labelled inherited.
func TestListMembershipsParentOwnerInherited(t *testing.T) {
	tr := newS21Tree(t, structs.VisibleTypePublic)
	rows, _, err := ListGroupMemberships(t.Context(), tr.childOwner, tr.child, db.ListOptions{})
	require.NoError(t, err)
	var found bool
	for _, r := range rows {
		if r.User.UserName == tr.rootOwner.Name {
			found = true
			assert.Equal(t, RoleOwner, r.Role)
			assert.Equal(t, SourceInherited, r.Source)
			assert.Equal(t, tr.root.Name, r.SourceGroup)
		}
	}
	assert.True(t, found, "parent owner listed")
}

// TestListMembershipsSharedPaging: BR-ORG-02-012, S31 :40, :90 (X12-37, X12-41): rows from a share follow the direct
// and inherited rows, paging spans both, and only the page's users are loaded.
func TestListMembershipsSharedPaging(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &slithub_share.Share{Kind: slithub_share.KindGroup, TargetID: 3, GroupID: 17, MaxRole: "developer"}))
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	all, total, err := ListGroupMemberships(ctx, admin, org3, db.ListOptionsAll)
	require.NoError(t, err)
	require.EqualValues(t, len(all), total)
	direct := 0
	for direct < len(all) && (all[direct].Source == SourceDirect || all[direct].Source == SourceInherited) {
		direct++
	}
	shared := all[direct:]
	byName := map[string]string{}
	for _, r := range shared {
		assert.Equal(t, SourceShared, r.Source, "only shared rows follow the direct and inherited rows")
		assert.Equal(t, "org17", r.SourceGroup)
		byName[r.User.UserName] = r.Role
	}
	// users 15 and 18 are in the Owners team of organisation 17 (fixtures): Owner capped at the Developer share
	assert.Equal(t, "developer", byName["user15"])
	assert.Equal(t, "developer", byName["user18"])
	require.GreaterOrEqual(t, len(shared), 2)

	page1, total1, err := ListGroupMemberships(ctx, admin, org3, db.ListOptions{Page: 1, PageSize: direct + 1})
	require.NoError(t, err)
	assert.Equal(t, total, total1)
	require.Len(t, page1, direct+1)
	assert.Equal(t, shared[0].User.ID, page1[direct].User.ID, "page 1 ends with the first shared row")
	page2, total2, err := ListGroupMemberships(ctx, admin, org3, db.ListOptions{Page: 2, PageSize: direct + 1})
	require.NoError(t, err)
	assert.Equal(t, total, total2)
	require.NotEmpty(t, page2)
	assert.Equal(t, shared[1].User.ID, page2[0].User.ID, "page 2 starts with the second shared row")
	past, totalPast, err := ListGroupMemberships(ctx, admin, org3, db.ListOptions{Page: 100, PageSize: direct + 1})
	require.NoError(t, err)
	assert.Empty(t, past)
	assert.Equal(t, total, totalPast)
}

// TestListMembershipsSharedLabels: BR-ORG-02-012 #6, contract S32 6(b): a member of a group receiving a share of the
// group is labelled shared; of a share of the parent group, inherited_shared, with the sharing group named.
func TestListMembershipsSharedLabels(t *testing.T) {
	tr := newS21Tree(t, structs.VisibleTypePublic)
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &slithub_share.Share{Kind: slithub_share.KindGroup, TargetID: tr.root.ID, GroupID: 17, MaxRole: "developer"}))
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	sources := func(org *organization.Organization) map[string]string {
		rows, _, err := ListGroupMemberships(ctx, admin, org, db.ListOptionsAll)
		require.NoError(t, err)
		out := map[string]string{}
		for _, r := range rows {
			if r.Source == SourceShared || r.Source == SourceInheritedShared {
				out[r.User.UserName] = r.Source
			}
		}
		return out
	}
	u15 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 15}) // in the Owners team of organisation 17
	assert.Equal(t, SourceShared, sources(tr.root)[u15.Name])
	assert.Equal(t, SourceInheritedShared, sources(tr.child)[u15.Name])
}
