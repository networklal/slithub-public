// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package explore

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repoindex_model "gitea.dev/models/slithub/repoindex"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExploreReadmeTwoFactorOverdue (SA-40, hook 3): an overdue session matches no README word.
func TestExploreReadmeTwoFactorOverdue(t *testing.T) {
	unittest.PrepareTestEnv(t)
	require.NoError(t, slithub_repoindex_model.Upsert(t.Context(), 1, "c1", "zzreadme"))
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorGraceHours, Value: int64(0)},
	})
	t.Cleanup(func() { registry.Replace(nil) })

	found := func(hasTwoFactor bool) int64 {
		sess := session.NewMockMemStore("readme2fa")
		require.NoError(t, sess.Set(session.KeyUserHasTwoFactorAuth, hasTwoFactor))
		ctx, _ := contexttest.MockContext(t, "GET /explore/repos", contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, ctx, 2)
		_, cond, ok := slithubRepoQuery(ctx, "zzreadme in:readme")
		require.True(t, ok)
		n, err := db.GetEngine(t.Context()).Where(cond).Count(new(repo_model.Repository))
		require.NoError(t, err)
		return n
	}
	assert.EqualValues(t, 1, found(true), "control")
	assert.Zero(t, found(false))
}
