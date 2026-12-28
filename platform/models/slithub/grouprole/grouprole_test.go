// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouprole

import (
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// org3 (fixtures: user2 in its Owners team) is the root of 3001 -> 3002 (depth 3); the subgroups have no rows of their own.
func TestRoles(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	grouptree.Replace([]grouptree.Node{{OrgID: 3001, ParentID: 3, Segment: "a", Depth: 2}, {OrgID: 3002, ParentID: 3001, Segment: "b", Depth: 3}},
		map[int64]string{3: "org3"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })

	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	for _, f := range []func(*testing.T, *user_model.User, int64) (bool, error){
		func(t *testing.T, u *user_model.User, id int64) (bool, error) { return IsOwner(t.Context(), u, id) },
		func(t *testing.T, u *user_model.User, id int64) (bool, error) {
			return IsMaintainer(t.Context(), u, id)
		},
		func(t *testing.T, u *user_model.User, id int64) (bool, error) { return IsMember(t.Context(), u, id) },
	} {
		ok, err := f(t, owner, 3002)
		require.NoError(t, err)
		assert.True(t, ok, "ancestor owner")

		restricted := *owner
		restricted.IsRestricted = true
		ok, err = f(t, &restricted, 3002)
		require.NoError(t, err)
		assert.False(t, ok, "restricted inherits nothing")

		ok, err = f(t, nil, 3002)
		require.NoError(t, err)
		assert.False(t, ok)
	}
	assert.True(t, SeesByAncestor(t.Context(), owner, 3002))
	restricted := *owner
	restricted.IsRestricted = true
	assert.False(t, SeesByAncestor(t.Context(), &restricted, 3002))
	assert.False(t, SeesByAncestor(t.Context(), owner, 3), "root has no ancestors")

	stranger := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	ok, err := IsMaintainer(t.Context(), stranger, 3002)
	require.NoError(t, err)
	assert.False(t, ok)
}
