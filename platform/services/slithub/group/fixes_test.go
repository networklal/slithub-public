// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	slithub_group_model "gitea.dev/models/slithub/group"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// PrepareLoadedTree resets the fixtures and loads the group tree from them, so no test reads a tree an earlier test
// left (A-183 (2): on PostgreSQL the reset reuses organisation ids such as 43). Exported for package group_test.
func PrepareLoadedTree(t *testing.T) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_group_model.Load(t.Context()))
}

func prepareTree(t *testing.T) (*user_model.User, *organization.Organization) {
	PrepareLoadedTree(t)
	t.Cleanup(func() { _ = slithub_group_model.Load(t.Context()) })
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
}

// TestListSubgroupsPublicOnly (X-04): a public-only token lists only public subgroups, before paging.
func TestListSubgroupsPublicOnly(t *testing.T) {
	owner, org3 := prepareTree(t)
	private := structs.VisibleTypePrivate
	_, err := CreateSubgroup(t.Context(), owner, org3, CreateOptions{Segment: "pub"})
	require.NoError(t, err)
	_, err = CreateSubgroup(t.Context(), owner, org3, CreateOptions{Segment: "priv", Visibility: &private})
	require.NoError(t, err)

	list, total, err := ListSubgroups(t.Context(), owner, org3, true, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	require.Len(t, list, 1)
	assert.Equal(t, structs.VisibleTypePublic, list[0].Visibility)
	list, total, err = ListSubgroups(t.Context(), owner, org3, false, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	assert.Len(t, list, 2)
}

// TestCheckVisible (X-06): an outsider of a private organisation gets util.ErrNotExist, a member nil.
func TestCheckVisible(t *testing.T) {
	PrepareLoadedTree(t)
	org := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 23})
	require.Equal(t, structs.VisibleTypePrivate, org.Visibility)
	outsider := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	assert.ErrorIs(t, CheckVisible(t.Context(), outsider, org), util.ErrNotExist)
	assert.NoError(t, CheckVisible(t.Context(), member, org))
}

// TestMoveGroupA23: within one tree the mover owns the old and the new parent; out of the tree an owner of the
// old parent; a site administrator always passes.
func TestMoveGroupA23(t *testing.T) {
	owner, org3 := prepareTree(t)
	ctx := t.Context()
	p1, err := CreateSubgroup(ctx, owner, org3, CreateOptions{Segment: "p1"})
	require.NoError(t, err)
	p2, err := CreateSubgroup(ctx, owner, org3, CreateOptions{Segment: "p2"})
	require.NoError(t, err)
	// user4 is a Maintainer of org3 (team1, write) and becomes the owner of the group it creates (D6)
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	g, err := CreateSubgroup(ctx, user4, p1, CreateOptions{Segment: "g"})
	require.NoError(t, err)

	err = MoveGroup(ctx, user4, g, p2, "")
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Equal(t, "move", ruleOf(t, err), "owner of the group only, within the tree")

	require.NoError(t, MoveGroup(ctx, owner, g, p2, ""), "owner of the old and the new parent")

	// org17: user2 is in a write team (Maintainer), so CanCreateSubgroup holds there; another tree
	org17 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 17})
	require.NoError(t, MoveGroup(ctx, owner, g, org17, ""), "owner of the source parent, out of the tree")

	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.True(t, admin.IsAdmin)
	require.NoError(t, MoveGroup(ctx, admin, g, p1, ""), "site administrator")
}
