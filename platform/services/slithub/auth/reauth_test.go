// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"testing"
	"time"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/registry"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsRecentAndTouch(t *testing.T) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthReauthWindowMinutes, Value: int64(2)}})
	t.Cleanup(func() { registry.Replace(nil) })
	now := time.Unix(1_800_000_000, 0)
	sess := session.NewMockMemStore("s")

	assert.False(t, IsRecent(sess, now), "a missing key is not recent")

	require.NoError(t, sess.Set(session.KeySlithubReauthUnix, now.Unix()-120))
	assert.True(t, IsRecent(sess, now), "exactly at the window edge is recent")
	require.NoError(t, sess.Set(session.KeySlithubReauthUnix, now.Unix()-121))
	assert.False(t, IsRecent(sess, now), "one second past the window is not recent")

	require.NoError(t, Touch(sess, now))
	assert.True(t, IsRecent(sess, now), "Touch makes a stale session recent")
}

func TestConfirm(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}) // fixture password "password"

	ok, err := Confirm(ctx, u2, "password", "")
	require.NoError(t, err)
	assert.True(t, ok)

	ok, err = Confirm(ctx, u2, "wrong", "")
	require.NoError(t, err)
	assert.False(t, ok)

	other := *u2
	other.ID = 4 // the sign-in returns user 2, whose ID differs from the doer's
	ok, err = Confirm(ctx, &other, "password", "")
	require.NoError(t, err)
	assert.False(t, ok)

	ok, err = Confirm(ctx, u2, "", "123456")
	require.NoError(t, err)
	assert.False(t, ok, "not enrolled")

	key, err := totp.Generate(totp.GenerateOpts{SecretSize: 40, Issuer: "slithub-test", AccountName: "reauth"})
	require.NoError(t, err)
	tfa := &auth_model.TwoFactor{UID: u2.ID}
	require.NoError(t, tfa.SetSecret(key.Secret()))
	require.NoError(t, auth_model.NewTwoFactor(ctx, tfa))
	code, err := totp.GenerateCode(key.Secret(), time.Now())
	require.NoError(t, err)

	ok, err = Confirm(ctx, u2, "", "000000")
	require.NoError(t, err)
	assert.False(t, ok, "wrong passcode")
	ok, err = Confirm(ctx, u2, "", code)
	require.NoError(t, err)
	assert.True(t, ok, "right passcode")
}

func TestAdminNeedsTwoFactor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	on := adminRequireTwoFactor
	adminRequireTwoFactor = func() bool { return true }
	t.Cleanup(func() { adminRequireTwoFactor = on })

	check := func(u *user_model.User, want bool) {
		t.Helper()
		got, err := AdminNeedsTwoFactor(ctx, u)
		require.NoError(t, err)
		assert.Equal(t, want, got, "user %d admin %v", u.ID, u.IsAdmin)
	}

	plain := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	check(plain, false)

	withTOTP := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 24}) // two_factor fixture
	withTOTP.IsAdmin = true
	check(withTOTP, false)

	const webauthnOnly = 1001
	_, err := auth_model.CreateCredential(ctx, webauthnOnly, "k", &webauthn.Credential{ID: []byte("f6-cred")})
	require.NoError(t, err)
	check(&user_model.User{ID: webauthnOnly, IsAdmin: true}, false)

	neither := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.True(t, neither.IsAdmin)
	check(neither, true)

	adminRequireTwoFactor = func() bool { return false }
	check(neither, false)
}
