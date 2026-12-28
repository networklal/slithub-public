// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Two trees without fixture rows: 9301 -> 9302 and 9401 -> 9402. User 8 is made restricted.
func TestListMembershipsScoped(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	grouptree.Replace([]grouptree.Node{{OrgID: 9302, ParentID: 9301, Segment: "c", Depth: 2}, {OrgID: 9402, ParentID: 9401, Segment: "c", Depth: 2}},
		map[int64]string{9301: "r1", 9401: "r2"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	ctx := t.Context()
	_, err := db.GetEngine(ctx).ID(8).Cols("is_restricted").Update(&user_model.User{IsRestricted: true})
	require.NoError(t, err)
	for _, r := range [][2]int64{{2, 9302}, {2, 9301}, {4, 9302}, {8, 9301}, {10, 9401}, {11, 9402}} {
		require.NoError(t, db.Insert(ctx, &organization.OrgUser{UID: r[0], OrgID: r[1]}))
	}

	rows, total, err := ListMemberships(ctx, 9302, db.ListOptions{})
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)
	assert.Equal(t, []*MembershipRow{{2, 9302}, {2, 9301}, {4, 9302}}, rows, "direct first per user; no restricted parent row; no other tree")

	rows, total, err = ListMemberships(ctx, 9302, db.ListOptions{Page: 2, PageSize: 1})
	require.NoError(t, err)
	assert.EqualValues(t, 3, total)
	assert.Equal(t, []*MembershipRow{{2, 9301}}, rows)

	rows, _, err = ListMemberships(ctx, 9301, db.ListOptions{})
	require.NoError(t, err)
	assert.Equal(t, []*MembershipRow{{2, 9301}, {8, 9301}}, rows, "a root lists its own rows, restricted included")
}
