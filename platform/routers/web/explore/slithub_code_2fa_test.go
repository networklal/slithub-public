// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package explore

import (
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExploreCodeTwoFactorOverdue (BR-IAM-01-024, X18b Y-4): a session whose second factor is overdue runs no code
// search on the explore page; an enrolled session runs it (the dummy test indexer fails every search, so a search that
// ran leaves CodeIndexerUnavailable set).
func TestExploreCodeTwoFactorOverdue(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.Indexer.RepoIndexerEnabled, true)()
	defer test.MockVariableValue(&setting.Service.Explore.DisableCodePage, false)()
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorGraceHours, Value: int64(0)},
	})
	t.Cleanup(func() { registry.Replace(nil) })

	search := func(hasTwoFactor bool) (searched bool, results any) {
		sess := session.NewMockMemStore("explore2fa")
		require.NoError(t, sess.Set(session.KeyUserHasTwoFactorAuth, hasTwoFactor))
		ctx, _ := contexttest.MockContext(t, "GET /explore/code?q=foo", contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, ctx, 2)
		Code(ctx)
		_, searched = ctx.Data["CodeIndexerUnavailable"]
		return searched, ctx.Data["SearchResults"]
	}
	searched, _ := search(true) // control
	assert.True(t, searched, "an enrolled session runs the search")
	searched, results := search(false)
	assert.False(t, searched, "an overdue session runs no search")
	assert.Empty(t, results)
}
