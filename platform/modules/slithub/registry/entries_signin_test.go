// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSigninEntries(t *testing.T) {
	keys := []string{
		KeyAuthPasswordSigninEnabled, KeyAuthPasskeySigninEnabled, KeyAuthFederatedPasswordBlock, KeyAuthTwofactorRequired,
		KeyAuthTwofactorGraceHours, KeyAuthLockoutAttempts, KeyAuthLockoutMinutes, KeyAuthGeneratedPasswordLength,
		KeySessionMaxPerUser, KeySessionActivitySeconds,
	}
	for _, key := range keys {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Len(t, strings.Split(key, "."), 2, key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
		assert.False(t, e.Lockable || e.AdminOnly || e.Soft || e.LogOnly, key)
		_, err := Validate(e, ScopeInstance, e.Default())
		assert.NoError(t, err, key)
	}
	for _, key := range []string{KeyAuthRecoveryAttemptsPerHour, KeyAuthRecoveryCodeCount, KeyAuthRecoveryCodeLength} { // contract S46 3.2
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Len(t, strings.Split(key, "."), 2, key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
		assert.True(t, e.AdminOnly, key)
		assert.False(t, e.Lockable || e.Soft || e.LogOnly, key)
		_, err := Validate(e, ScopeInstance, e.Default())
		assert.NoError(t, err, key)
	}
	defer test.MockVariableValue(&setting.Service.EnablePasswordSignInForm, false)()
	defer test.MockVariableValue(&setting.TwoFactorAuthEnforced, true)()
	e, _ := Lookup(KeyAuthPasswordSigninEnabled)
	assert.Equal(t, false, e.Default())
	e, _ = Lookup(KeyAuthTwofactorRequired)
	assert.Equal(t, TwofactorAll, e.Default())
	_, err := Validate(e, ScopeInstance, "nobody")
	assert.ErrorContains(t, err, "rule enum")
}

func TestProtectedPathsDefault(t *testing.T) {
	e, ok := Lookup(KeyRatelimitProtectedPaths)
	require.True(t, ok)
	def := e.Default().(string)
	paths := strings.Split(def, ",")
	for _, p := range []string{"/user/two_factor", "/user/two_factor/scratch", "/user/link_account_signin", "/user/settings/security/git_session", "/user/sign_up"} {
		assert.Contains(t, paths, p)
	}
	_, err := Validate(e, ScopeInstance, def)
	assert.NoError(t, err)

	e, ok = Lookup(KeySessionMaxLifetimeHours)
	require.True(t, ok)
	assert.Equal(t, int64(0), e.Default())
	assert.True(t, e.AdminOnly)
	_, err = Validate(e, ScopeInstance, int64(8761))
	assert.ErrorContains(t, err, "rule max")
}

func TestOrgTwoFactorEntries(t *testing.T) {
	for _, key := range []string{KeyAuthOrgTwofactorRequired, KeyAuthOrgTwofactorSecureOnly} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Len(t, strings.Split(key, "."), 2, key)
		assert.Equal(t, []ScopeKind{ScopeOrg}, e.Scopes, key)
		assert.False(t, e.Lockable, key)
		assert.False(t, e.AdminOnly, key)
		assert.Equal(t, false, e.Default(), key)
		_, err := Validate(e, ScopeOrg, true)
		assert.NoError(t, err, key)
		_, err = Validate(e, ScopeInstance, true)
		assert.ErrorContains(t, err, "rule scope", key)
	}
}
