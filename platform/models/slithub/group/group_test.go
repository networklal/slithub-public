// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTreeRows needs the unittest database: org3 is the root of 3001 -> 3002.
func TestTreeRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: 3001, ParentID: 3, Segment: "A", Depth: 2}))
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: 3002, ParentID: 3001, Segment: "b", Depth: 3}))
	assert.Error(t, Insert(ctx, &GroupTree{OrgID: 3003, ParentID: 3, Segment: "a", Depth: 2}), "same lower segment")
	require.NoError(t, Load(ctx))
	p, ok := grouptree.PathOf(3002)
	assert.True(t, ok)
	assert.Equal(t, "org3/A/b", p)

	require.Error(t, DeleteNode(ctx, 3001), "has subgroups")

	require.NoError(t, AddRedirect(ctx, "g1/old", 3002))
	require.NoError(t, AddRedirect(ctx, "g1x/old", 3002))
	require.NoError(t, AddRedirect(ctx, "g1_y/old", 3002))
	require.NoError(t, DeleteRedirectsUnder(ctx, "g1/"))
	unittest.AssertNotExistsBean(t, &GroupPathRedirect{LowerOldPath: "g1/old"})
	unittest.AssertExistsAndLoadBean(t, &GroupPathRedirect{LowerOldPath: "g1x/old"})
	unittest.AssertExistsAndLoadBean(t, &GroupPathRedirect{LowerOldPath: "g1_y/old"})

	// moving 3001 under a deeper parent shifts its subtree's depth
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: 3004, ParentID: 3, Segment: "c", Depth: 2}))
	require.NoError(t, Load(ctx))
	require.NoError(t, Move(ctx, 3001, 3004, "A", 3))
	unittest.AssertExistsAndLoadBean(t, &GroupTree{OrgID: 3002, Depth: 4}, unittest.OrderBy("org_id")) // the table has no id column
}

func TestHasChildrenReadsDatabase(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Load(ctx))
	const parentID = 84100
	const childID = 84101
	err := db.WithTx(ctx, func(ctx context.Context) error {
		has, err := HasChildren(ctx, parentID)
		require.NoError(t, err)
		require.False(t, has)
		require.NoError(t, db.Insert(ctx, &GroupTree{OrgID: childID, ParentID: parentID, Segment: "x17c-child", LowerSegment: "x17c-child", Depth: 2}))
		require.Empty(t, grouptree.Children(parentID))
		has, err = HasChildren(ctx, parentID)
		require.NoError(t, err)
		require.True(t, has)
		return DeleteNode(ctx, parentID)
	})
	require.ErrorContains(t, err, "group has subgroups; delete them first")
	unittest.AssertNotExistsBean(t, &GroupTree{OrgID: childID}, unittest.OrderBy("org_id"))
}
