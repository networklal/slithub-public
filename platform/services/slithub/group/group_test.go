// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"
	"errors"
	"strings"
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ruleOf(t *testing.T, err error) string {
	var re *RuleError
	require.True(t, errors.As(err, &re), "%v", err)
	return re.Rule
}

// TestCreateSubgroup needs the unittest database (org3 owned by user2).
func TestCreateSubgroup(t *testing.T) {
	PrepareLoadedTree(t)
	require.NoError(t, slithub_group_model.Load(t.Context()))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})

	sg, err := CreateSubgroup(t.Context(), owner, org3, CreateOptions{Segment: "team-a"})
	require.NoError(t, err)
	assert.Equal(t, grouptree.InternalName(sg.ID), sg.Name)
	assert.Equal(t, 2, grouptree.Depth(sg.ID))
	p, ok := grouptree.PathOf(sg.ID)
	assert.True(t, ok)
	assert.Equal(t, "org3/team-a", p)
	unittest.AssertExistsAndLoadBean(t, &slithub_group_model.GroupTree{OrgID: sg.ID, ParentID: 3}, unittest.OrderBy("org_id")) // the table has no id column

	_, err = CreateSubgroup(t.Context(), owner, org3, CreateOptions{Segment: "TEAM-A"})
	assert.Equal(t, "taken", ruleOf(t, err))
	assert.ErrorIs(t, err, util.ErrAlreadyExist)

	for _, bad := range []string{"sg-5", "a'b", "../x", strings.Repeat("a", int(registry.Int(registry.KeyGroupsSegmentMaxLength, registry.Scope{Kind: registry.ScopeInstance}))+1)} {
		before := unittest.GetCount(t, &slithub_group_model.GroupTree{})
		_, err = CreateSubgroup(t.Context(), owner, org3, CreateOptions{Segment: bad})
		assert.Equal(t, "name", ruleOf(t, err), bad)
		assert.Equal(t, before, unittest.GetCount(t, &slithub_group_model.GroupTree{}), bad)
	}

	_, err = ParseVisibility("secret")
	assert.Equal(t, "visibility", ruleOf(t, err))

	list, total, err := ListSubgroups(t.Context(), owner, org3, false, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Len(t, list, 1)
}

// TestMaxDepth needs the unittest database.
func TestMaxDepth(t *testing.T) {
	PrepareLoadedTree(t)
	require.NoError(t, slithub_group_model.Load(t.Context()))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	parent := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	limit := int(registry.Int(registry.KeyGroupsMaxDepth, registry.Scope{Kind: registry.ScopeInstance}))
	for d := 2; d <= limit; d++ {
		sg, err := CreateSubgroup(t.Context(), owner, parent, CreateOptions{Segment: "l" + strings.Repeat("x", d)})
		require.NoError(t, err)
		parent = sg
	}
	_, err := CreateSubgroup(t.Context(), owner, parent, CreateOptions{Segment: "toodeep"})
	assert.Equal(t, registry.KeyGroupsMaxDepth, ruleOf(t, err))
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
}

// TestMoveGroup needs the unittest database.
func TestMoveGroup(t *testing.T) {
	PrepareLoadedTree(t)
	require.NoError(t, slithub_group_model.Load(t.Context()))
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	a, err := CreateSubgroup(t.Context(), owner, org3, CreateOptions{Segment: "a"})
	require.NoError(t, err)
	b, err := CreateSubgroup(t.Context(), owner, org3, CreateOptions{Segment: "b"})
	require.NoError(t, err)

	assert.Equal(t, "cycle", ruleOf(t, MoveGroup(t.Context(), owner, a, a, "")))
	assert.Equal(t, "root", ruleOf(t, MoveGroup(t.Context(), owner, org3, org3, "")))

	require.NoError(t, MoveGroup(t.Context(), owner, a, b, ""))
	p, _ := grouptree.PathOf(a.ID)
	assert.Equal(t, "org3/b/a", p)
	np, moved := grouptree.Rewrite("/org3/a/r", "")
	assert.Equal(t, "/"+a.Name+"/r", np)
	require.NotNil(t, moved)
	assert.Equal(t, "/org3/b/a/r", moved.Location)

	// a repository taking the old path drops the redirect
	require.NoError(t, ClaimRepoName(t.Context(), org3.AsUser(), "a"))
	_, moved = grouptree.Rewrite("/org3/a", "")
	assert.Nil(t, moved)
}

// TestCreateSubgroupRefusesDeletedParent (A-315): the checks of CreateSubgroup read a parent whose deletion commits
// before the transaction, in reverse of the usual order. The recheck under the version row refuses after the new
// organisation was written, and the rollback leaves no orphan, no organisation, team or tree row, and no version change.
func TestCreateSubgroupRefusesDeletedParent(t *testing.T) {
	PrepareLoadedTree(t)
	t.Cleanup(func() { _ = slithub_group_model.Load(context.WithoutCancel(t.Context())) })
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1, IsAdmin: true}) // passes the owner check without rows of the parent
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	stale := &organization.Organization{Name: "x17c-gone-parent"}
	require.NoError(t, organization.CreateOrganization(ctx, stale, owner))
	require.NoError(t, slithub_group_model.Load(ctx))

	// the deletion commits first: the row of the parent is gone and the tree is loaded without it
	_, err := db.GetEngine(ctx).ID(stale.ID).Delete(new(user_model.User))
	require.NoError(t, err)
	require.NoError(t, slithub_group_model.Load(ctx))

	beans := []any{
		new(user_model.User), new(organization.OrgUser), new(organization.Team), new(organization.TeamUser),
		new(slithub_group_model.GroupTree), new(slithub_group_model.GroupPathRedirect), new(audit_model.Event),
	}
	counts := func() []int {
		n := make([]int, len(beans))
		for i, bean := range beans {
			n[i] = unittest.GetCount(t, bean)
		}
		return n
	}
	versions := func() (list []slithub_group_model.TreeVersion) {
		require.NoError(t, db.GetEngine(ctx).Asc("id").Find(&list))
		return list
	}
	countsBefore, versionsBefore := counts(), versions()

	sg, err := CreateSubgroup(ctx, admin, stale, CreateOptions{Segment: "late"})
	assert.Nil(t, sg)
	var gone user_model.ErrUserNotExist
	require.True(t, errors.As(err, &gone), "the recheck in the transaction refused: %v", err)
	assert.Equal(t, stale.ID, gone.UID)

	unittest.AssertNotExistsBean(t, &slithub_group_model.GroupTree{ParentID: stale.ID}, unittest.OrderBy("org_id"))
	assert.Empty(t, grouptree.Children(stale.ID))
	assert.Equal(t, countsBefore, counts(), "no row of the subgroup survives")
	assert.Equal(t, versionsBefore, versions(), "the version raised in the transaction rolled back")
}
