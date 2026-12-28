// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouprole_test // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/slithub/grouprole"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

func TestActing(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	acting := func(ctx context.Context, owner, uid int64) *user_model.User {
		sa, err := grouprole.Acting(ctx, owner, uid)
		require.NoError(t, err)
		return sa
	}
	assert.Nil(t, acting(t.Context(), 3, 2), "no delegate")
	ctx := delegated(t, 2, 5)
	assert.Nil(t, acting(ctx, 3, 4), "another user than the member")
	assert.Nil(t, acting(ctx, 2, 2), "the member's own namespace")
	assert.Nil(t, acting(ctx, 3, 5), "the service account asked for itself")
	require.NotNil(t, acting(ctx, 3, 2))
	assert.EqualValues(t, 5, acting(ctx, 3, 2).ID)
	_, err := grouprole.Acting(delegated(t, 2, 999999), 3, 2)
	assert.Error(t, err, "no row of the service account")
}

func TestIsOwnerActing(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	owner := func(ctx context.Context) bool {
		ok, err := grouprole.IsOwnerActing(ctx, member, 3)
		require.NoError(t, err)
		return ok
	}
	assert.True(t, owner(t.Context()), "no delegate")
	assert.False(t, owner(delegated(t, 2, 5)), "the service account is no owner")
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUser{OrgID: 3, TeamID: 1, UID: 5}))
	assert.True(t, owner(delegated(t, 2, 5)), "both own")
}
