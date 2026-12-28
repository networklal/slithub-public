// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"testing"

	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSaveSigninSettings(t *testing.T) {
	prepareS4(t)
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	in := LoadSigninSettings()
	in.LockoutAttempts = 5
	assert.ErrorIs(t, SaveSigninSettings(ctx, user, in), util.ErrPermissionDenied)

	bad := in
	bad.TwofactorRequired = "nobody"
	err := SaveSigninSettings(ctx, admin, bad)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "rule enum")

	require.NoError(t, db.Insert(ctx, &slithub_signin_model.TwofactorGrace{UserID: 2, StartedUnix: 1}))
	in.TwofactorRequired = registry.TwofactorAdmins
	require.NoError(t, SaveSigninSettings(ctx, admin, in))
	got := LoadSigninSettings()
	assert.EqualValues(t, 5, got.LockoutAttempts)
	assert.Equal(t, registry.TwofactorAdmins, got.TwofactorRequired)
	has, err := db.GetEngine(ctx).Where("user_id = ?", 2).Exist(new(slithub_signin_model.TwofactorGrace))
	require.NoError(t, err)
	assert.False(t, has, "grace rows cleared")

	require.NoError(t, RestorePasswordSignin(ctx, admin))
	assert.Equal(t, registry.ScopeInstance, registry.Resolve(registry.KeyAuthPasswordSigninEnabled, registry.Scope{Kind: registry.ScopeInstance}).Source)
	assert.ErrorIs(t, RestorePasswordSignin(ctx, user), util.ErrPermissionDenied)
}
