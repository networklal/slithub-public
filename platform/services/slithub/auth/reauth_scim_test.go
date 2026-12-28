// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"testing"

	slithub_scim_model "gitea.dev/models/slithub/scim"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAdminNeedsTwoFactorSCIMBot (X11-24, D-83): the SCIM token Bot is an administrator without a factor like any
// other; its exemption lives only in the /scim/v2 guard (SCIMTokenRequest).
func TestAdminNeedsTwoFactorSCIMBot(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	on := adminRequireTwoFactor
	adminRequireTwoFactor = func() bool { return true }
	t.Cleanup(func() { adminRequireTwoFactor = on })

	const botID = 2001
	bot := &user_model.User{ID: botID, IsAdmin: true, Type: user_model.UserTypeBot}
	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindToken, LocalID: botID}))
	need, err := AdminNeedsTwoFactor(ctx, bot)
	require.NoError(t, err)
	assert.True(t, need, "the Bot with the token row needs a factor outside /scim/v2")

	individual := &user_model.User{ID: botID, IsAdmin: true, Type: user_model.UserTypeIndividual}
	need, err = AdminNeedsTwoFactor(ctx, individual)
	require.NoError(t, err)
	assert.True(t, need)
}

// TestSCIMTokenRequest (X11-24, D-83): only the Bot of the token row with exactly the row's token.
func TestSCIMTokenRequest(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const botID, tokenID = 2002, 501
	bot := &user_model.User{ID: botID, IsAdmin: true, Type: user_model.UserTypeBot}

	ok, err := SCIMTokenRequest(ctx, bot, tokenID)
	require.NoError(t, err)
	assert.False(t, ok, "no token row")

	require.NoError(t, slithub_scim_model.Insert(ctx, &slithub_scim_model.Mapping{Kind: slithub_scim_model.KindToken, LocalID: botID, TokenID: tokenID}))
	ok, err = SCIMTokenRequest(ctx, bot, tokenID)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = SCIMTokenRequest(ctx, bot, tokenID+1)
	require.NoError(t, err)
	assert.False(t, ok, "another token of the Bot")
	ok, err = SCIMTokenRequest(ctx, &user_model.User{ID: botID, IsAdmin: true, Type: user_model.UserTypeIndividual}, tokenID)
	require.NoError(t, err)
	assert.False(t, ok, "an individual with the row's user ID")
	assert.True(t, IsSCIMBot(ctx, bot))
}
