// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIdentityEntriesDefaults(t *testing.T) {
	keys := []string{
		KeySignupUserCap, KeySessionRememberMeEnabled, KeySessionGitTwofactorRequired, KeySessionGitTwofactorMinutes,
		KeyTokenExpiryRequired, KeyTokenMaxLifetimeDays, KeyTokenRevokeGraceHours, KeyTokenBotInactiveDays,
		KeySSHKeyExpiryRequired, KeySSHKeyMaxLifetimeDays,
	}
	for _, key := range keys {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Len(t, strings.Split(key, "."), 2, key)
		_, err := Validate(e, ScopeInstance, e.Default())
		assert.NoError(t, err, key)
	}
	e, _ := Lookup(KeySessionGitTwofactorMinutes)
	_, err := Validate(e, ScopeInstance, int64(0))
	assert.ErrorContains(t, err, "rule min")
}

func TestBool(t *testing.T) {
	t.Cleanup(func() { Replace(nil) })
	Replace(nil)
	assert.True(t, Bool(KeySSHKeyExpiryRequired, Scope{Kind: ScopeInstance}))
	assert.Panics(t, func() { Bool(KeySignupUserCap, Scope{Kind: ScopeInstance}) })
}

func TestTokenExpiryRequiredDefaultOn(t *testing.T) {
	e, ok := Lookup(KeyTokenExpiryRequired)
	require.True(t, ok)
	assert.Equal(t, true, e.Default(), "A-56")
}
