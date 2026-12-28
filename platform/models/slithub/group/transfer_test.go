// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"context"
	"errors"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAttachDetachDepth: org3 -> a (org7) -> b (org17); org7 is detached and attached again below org6.
func TestAttachDetachDepth(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: 7, ParentID: 3, Segment: "a", Depth: 2}))
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: 17, ParentID: 7, Segment: "b", Depth: 3}))
	require.NoError(t, Load(ctx))
	ids, err := SubtreeIDs(ctx, 7)
	require.NoError(t, err)
	assert.Equal(t, []int64{7, 17}, ids)

	require.NoError(t, Detach(ctx, 7))
	has, err := db.GetEngine(ctx).Where("org_id = ?", 7).Exist(&GroupTree{})
	require.NoError(t, err)
	assert.False(t, has)
	unittest.AssertExistsAndLoadBean(t, &GroupTree{OrgID: 17, Depth: 2}, unittest.OrderBy("org_id"))
	require.NoError(t, Load(ctx))

	require.NoError(t, Attach(ctx, 7, 6, "a", grouptree.Depth(6)+1))
	unittest.AssertExistsAndLoadBean(t, &GroupTree{OrgID: 7, ParentID: 6, Depth: 2}, unittest.OrderBy("org_id"))
	unittest.AssertExistsAndLoadBean(t, &GroupTree{OrgID: 17, Depth: 3}, unittest.OrderBy("org_id"))
}

func TestSubtreeIDsReadsDatabase(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Load(ctx))
	const topID, childID, grandchildID = 84201, 84202, 84203
	rollback := errors.New("rollback synthetic subtree")
	err := db.WithTx(ctx, func(ctx context.Context) error {
		require.NoError(t, db.Insert(ctx,
			&GroupTree{OrgID: topID, ParentID: 3, Segment: "x17c-top", LowerSegment: "x17c-top", Depth: 2},
			&GroupTree{OrgID: childID, ParentID: topID, Segment: "x17c-child", LowerSegment: "x17c-child", Depth: 3},
			&GroupTree{OrgID: grandchildID, ParentID: childID, Segment: "x17c-grandchild", LowerSegment: "x17c-grandchild", Depth: 4},
		))
		ids, err := SubtreeIDs(ctx, topID)
		require.NoError(t, err)
		assert.Equal(t, []int64{topID, childID, grandchildID}, ids)
		return rollback
	})
	require.ErrorIs(t, err, rollback)
	unittest.AssertNotExistsBean(t, &GroupTree{OrgID: topID}, unittest.OrderBy("org_id"))
}

func TestShiftDepthUsesDatabaseSubtree(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, Load(ctx))
	const parentID, childID, grandchildID = 84200, 84204, 84205
	require.NoError(t, db.Insert(ctx,
		&GroupTree{OrgID: childID, ParentID: parentID, Segment: "x17c-child", LowerSegment: "x17c-child", Depth: 2},
		&GroupTree{OrgID: grandchildID, ParentID: childID, Segment: "x17c-grandchild", LowerSegment: "x17c-grandchild", Depth: 3},
	))
	require.NoError(t, shiftDepth(ctx, parentID, 2))
	assert.Equal(t, 4, unittest.AssertExistsAndLoadBean(t, &GroupTree{OrgID: childID}, unittest.OrderBy("org_id")).Depth)
	assert.Equal(t, 5, unittest.AssertExistsAndLoadBean(t, &GroupTree{OrgID: grandchildID}, unittest.OrderBy("org_id")).Depth)
}
