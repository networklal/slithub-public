// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"
	"time"

	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/modules/slithub/registry"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/contexttest"
	slithub_signin "gitea.dev/services/slithub/signin"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeleteAccountLockedUserAnswersJSONError(t *testing.T) {
	prepareAudited(t, registry.KeyAuthLockoutAttempts, int64(10))
	for range 10 {
		_, _, err := auth_service.UserSignIn(t.Context(), "user5", "wrong")
		require.Error(t, err)
	}
	_, _, err := auth_service.UserSignIn(t.Context(), "user5", "password")
	require.ErrorIs(t, err, slithub_signin.ErrAccountLocked)

	ctx, resp := contexttest.MockContext(t, "POST /user/settings/account/delete")
	contexttest.LoadUser(t, ctx, 5)
	assert.True(t, RespondSignInRefusal(ctx, err))
	assert.Equal(t, http.StatusBadRequest, resp.Code)
	assert.Contains(t, resp.Body.String(), "slithub.auth.account_locked")

	ctx, resp = contexttest.MockContext(t, "POST /user/settings/account/delete")
	assert.True(t, RespondSignInRefusal(ctx, slithub_signin.ErrFederatedPassword))
	assert.Contains(t, resp.Body.String(), "form.enterred_invalid_password")

	ctx, _ = contexttest.MockContext(t, "POST /user/settings/account/delete")
	assert.False(t, RespondSignInRefusal(ctx, assert.AnError))
}

func TestAccountPostOldPasswordCountsTowardLockout(t *testing.T) {
	prepareAudited(t, registry.KeyAuthLockoutAttempts, int64(2))
	check := func(password string) bool {
		ctx, _ := contexttest.MockContext(t, "POST /user/settings/account")
		contexttest.LoadUser(t, ctx, 4)
		return OldPasswordValid(ctx, password)
	}
	assert.False(t, check("wrong"))
	assert.False(t, check("wrong"))
	lock, err := slithub_signin_model.GetLock(t.Context(), 4)
	require.NoError(t, err)
	require.NotNil(t, lock)
	assert.Greater(t, int64(lock.LockedUntilUnix), time.Now().Unix(), "two wrong passwords lock the account")
	assert.False(t, check("password"), "the right password is refused while locked")
}
