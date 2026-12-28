// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role_test // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_role_model "gitea.dev/models/slithub/role"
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

func TestRepoGrantDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	add := func(uid int64) {
		require.NoError(t, db.Insert(t.Context(), &slithub_role_model.Assignment{
			TargetType: slithub_role_model.ScopeRepo, TargetID: repo.ID,
			PrincipalType: slithub_role_model.PrincipalUser, PrincipalID: uid, RoleKey: slithub_role_model.KeyMaintain,
		}))
	}
	get := func(ctx context.Context) slithub_role_model.Grant {
		g, err := slithub_role_model.RepoGrant(ctx, repo, member)
		require.NoError(t, err)
		return g
	}
	add(4)
	own := get(t.Context())
	require.True(t, own.Has(slithub_role_model.PermManageDeployTokens))
	g := get(delegated(t, 4, 5))
	assert.False(t, g.Has(slithub_role_model.PermManageDeployTokens))
	assert.Zero(t, g.Rank)
	add(5)
	g = get(delegated(t, 4, 5))
	assert.True(t, g.Has(slithub_role_model.PermManageDeployTokens))
	assert.Equal(t, own.Rank, g.Rank)
}
