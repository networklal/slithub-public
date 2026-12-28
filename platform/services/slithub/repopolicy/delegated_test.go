// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repopolicy // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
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

func TestIsRepoOwnerDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // of org3, owned by user2
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	owner := func(ctx context.Context) bool {
		ok, err := IsRepoOwner(ctx, member, repo)
		require.NoError(t, err)
		return ok
	}
	assert.True(t, owner(t.Context()))
	assert.False(t, owner(delegated(t, 2, 5)))
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUser{OrgID: 3, TeamID: 1, UID: 5}))
	assert.True(t, owner(delegated(t, 2, 5)))
}
