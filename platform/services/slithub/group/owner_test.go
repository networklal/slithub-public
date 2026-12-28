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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeBot(t *testing.T, id int64) *user_model.User {
	_, err := db.GetEngine(t.Context()).ID(id).Cols("type").Update(&user_model.User{Type: user_model.UserTypeBot})
	require.NoError(t, err)
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

// TestHumanOwnerLeftCountsAncestors needs the unittest database (org17 owners 15 and 18; org3 owner 2).
func TestHumanOwnerLeftCountsAncestors(t *testing.T) {
	PrepareLoadedTree(t)
	ctx := t.Context()
	require.NoError(t, slithub_group_model.Load(ctx))
	u15 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 15})
	left, err := HumanOwnerLeft(ctx, 17, u15)
	require.NoError(t, err)
	assert.True(t, left) // user18 is a human owner

	bot := makeBot(t, 18)
	left, err = HumanOwnerLeft(ctx, 17, u15)
	require.NoError(t, err)
	assert.False(t, left) // only a bot would stay
	left, err = HumanOwnerLeft(ctx, 17, bot)
	require.NoError(t, err)
	assert.True(t, left) // a bot leaver is never refused

	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})
	sg, err := CreateSubgroup(ctx, owner, org3, CreateOptions{Segment: "owned"})
	require.NoError(t, err)
	left, err = HumanOwnerLeft(ctx, sg.ID, owner)
	require.NoError(t, err)
	assert.False(t, left) // the only human owner, here and above
	require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: 3, TeamID: 1, UID: 4}))
	left, err = HumanOwnerLeft(ctx, sg.ID, owner)
	require.NoError(t, err)
	assert.True(t, left) // user4 owns the parent
}
