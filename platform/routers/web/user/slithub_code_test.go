// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user

import (
	"context"
	"testing"

	"gitea.dev/models/organization"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOwnerCodeSearchRefusals (BR-IAM-01-024, BR-ORG-04-018, X18b Y-4): the owner code page runs no search for a
// session whose second factor is overdue, nor for an owner whose single sign-on rule refuses the session. The dummy test
// indexer fails every search, so a search that ran leaves CodeIndexerUnavailable set.
func TestOwnerCodeSearchRefusals(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.Indexer.RepoIndexerEnabled, true)()
	t.Cleanup(func() { registry.Replace(nil) })
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})

	search := func(hasTwoFactor bool, credential string) bool {
		sess := session.NewMockMemStore("owner2fa")
		require.NoError(t, sess.Set(session.KeyUserHasTwoFactorAuth, hasTwoFactor))
		ctx, _ := contexttest.MockContext(t, "GET /org3/-/code?q=foo", contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, ctx, 2)
		ctx.ContextUser = org3.AsUser()
		if credential != "" {
			ctx.Data[middleware.ContextDataKeyAuthCredential] = credential
		}
		CodeSearch(ctx)
		_, searched := ctx.Data["CodeIndexerUnavailable"]
		return searched
	}

	// (i), (ii) two-factor overdue
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorGraceHours, Value: int64(0)},
	})
	assert.False(t, search(false, ""), "an overdue session runs no search")
	assert.True(t, search(true, ""), "control: an enrolled session runs it")
	registry.Replace(nil)

	// (iii), (iv) the owner enforces single sign-on
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), org3.ID, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3.ID)
		_, _ = slithub_ssoenforce_model.DeleteAuthorization(context.Background(), org3.ID, slithub_ssoenforce_model.KindToken, 994, 2)
		slithub_ssoenforce_model.ResetCache()
	})
	assert.False(t, search(true, ""), "an enforcing owner refuses a session without the sign-on mark")

	_, err := slithub_ssoenforce_model.InsertAuthorization(t.Context(), &slithub_ssoenforce_model.Authorization{OwnerID: org3.ID, UserID: 2, Kind: slithub_ssoenforce_model.KindToken, CredentialID: 994, CreatedBy: 2})
	require.NoError(t, err)
	assert.True(t, search(true, "access-token:994"), "control: with the authorization the search runs")
}
