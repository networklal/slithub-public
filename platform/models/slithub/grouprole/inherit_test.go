// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouprole

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// org3 (user2 in its Owners team) is the root of 3001 -> 3002; 9100 is an unrelated root without rows.
func TestInheritsOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	grouptree.Replace([]grouptree.Node{{OrgID: 3001, ParentID: 3, Segment: "a", Depth: 2}, {OrgID: 3002, ParentID: 3001, Segment: "b", Depth: 3}},
		map[int64]string{3: "org3", 9100: "other"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	ctx := t.Context()
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	assert.True(t, InheritsOwner(ctx, owner, 3002), "owner of the root is owner in its grandchild")
	assert.True(t, InheritsOwner(ctx, owner, 3), "direct owner")
	assert.False(t, InheritsOwner(ctx, owner, 9100), "not in an unrelated root")
	restricted := *owner
	restricted.IsRestricted = true
	assert.False(t, InheritsOwner(ctx, &restricted, 3002), "restricted inherits nothing")
	assert.False(t, InheritsOwner(ctx, nil, 3002))
}

func TestModeIn(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	grouptree.Replace([]grouptree.Node{{OrgID: 3001, ParentID: 3, Segment: "a", Depth: 2}}, map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	ctx := t.Context()
	e := db.GetEngine(ctx)
	insert := func(table string, row map[string]any) {
		_, err := e.Table(table).Insert(row)
		require.NoError(t, err)
	}
	// 9201: write team; 9202: read team with the code unit; 9203: bare org_user row; 9204: nothing
	insert("team", map[string]any{"id": 9201, "org_id": 9201, "lower_name": "w", "name": "w", "authorize": int(perm.AccessModeWrite)})
	insert("team_user", map[string]any{"org_id": 9201, "team_id": 9201, "uid": 4})
	insert("org_user", map[string]any{"org_id": 9201, "uid": 4})
	insert("team", map[string]any{"id": 9202, "org_id": 9202, "lower_name": "r", "name": "r", "authorize": int(perm.AccessModeNone)})
	insert("team_unit", map[string]any{"org_id": 9202, "team_id": 9202, "type": int(unit.TypeCode), "access_mode": int(perm.AccessModeRead)})
	insert("team_user", map[string]any{"org_id": 9202, "team_id": 9202, "uid": 4})
	insert("org_user", map[string]any{"org_id": 9202, "uid": 4})
	insert("org_user", map[string]any{"org_id": 9203, "uid": 4})

	for _, c := range []struct {
		uid, org int64
		want     perm.AccessMode
	}{
		{2, 3, perm.AccessModeOwner},
		{4, 9201, perm.AccessModeWrite},
		{4, 9202, perm.AccessModeRead},
		{4, 9203, perm.AccessModeRead},
		{4, 9204, perm.AccessModeNone},
		{2, 3001, perm.AccessModeNone}, // ancestors left out
	} {
		got, err := ModeIn(ctx, c.uid, c.org)
		require.NoError(t, err)
		assert.Equal(t, c.want, got, "uid %d org %d", c.uid, c.org)
	}
}
