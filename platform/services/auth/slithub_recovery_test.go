// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-03-023

import (
	"errors"
	"testing"

	"gitea.dev/models/db"
	slithub_recovery_model "gitea.dev/models/slithub/recovery"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUserSignInRefusesSetupAccount: every password path but the sign-in form (Basic, linking, OpenID, account
// settings, re-authentication) goes through UserSignIn, which refuses the setup account without using a code.
func TestUserSignInRefusesSetupAccount(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(slithub_recovery_model.Setup))
	require.NoError(t, err)
	require.NoError(t, slithub_recovery_model.InsertSetup(ctx, &slithub_recovery_model.Setup{Shortcode: "acme", UserID: 2}))
	t.Cleanup(func() { _, _ = db.GetEngine(ctx).Where("1=1").Delete(new(slithub_recovery_model.Setup)) })
	const code = "s46codeForUserTwo" // secret-scan:fixture test-only value
	require.NoError(t, slithub_recovery_model.ReplaceCodes(ctx, 2, []string{code}))

	_, _, err = UserSignIn(ctx, "user2", code)
	assert.ErrorIs(t, err, slithub_recovery_model.ErrSetupPassword)
	assert.True(t, errors.Is(err, util.ErrInvalidArgument), "the normal wrong-password result")
	n, err := slithub_recovery_model.CountUnused(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n, "no code consumed")

	_, _, err = UserSignIn(ctx, "user2@example.com", "password")
	assert.ErrorIs(t, err, slithub_recovery_model.ErrSetupPassword, "also by email and with the old password")
}
