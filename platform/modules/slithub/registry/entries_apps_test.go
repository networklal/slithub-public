// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppsEntries(t *testing.T) {
	for key, def := range map[string]int64{
		KeyAppsMaxCallbackURLs: 10, KeyAppsMaxPerOwner: 100, KeyAppsTokenMinutes: 60, KeyAppsJWTMaxSeconds: 600, KeyAppsMaxKeys: 25,
	} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, def, e.Default(), key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
		assert.True(t, e.AdminOnly, key)
		assert.Len(t, strings.Split(key, "."), 2)
	}
	e, ok := Lookup(KeyAppsInstallApproval)
	require.True(t, ok)
	assert.Equal(t, false, e.Default())
	assert.True(t, e.AllowsScope(ScopeOrg))
	e, ok = Lookup(KeyAppsWhoMayRequest)
	require.True(t, ok)
	assert.Equal(t, AppsRequestMembers, e.Default())
	_, err := Validate(e, ScopeOrg, "everyone")
	assert.Error(t, err)
}

// TestTokenMinutesMax: an installation token lives at most one hour (X13-57, BR-API-04-007 #2).
func TestTokenMinutesMax(t *testing.T) {
	e, ok := Lookup(KeyAppsTokenMinutes)
	require.True(t, ok)
	_, err := Validate(e, ScopeInstance, int64(61))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule max")
	_, err = Validate(e, ScopeInstance, int64(60))
	assert.NoError(t, err)
	for _, k := range []string{KeyRatelimitAppMintLimit, KeyRatelimitAppMintWindow, KeyRatelimitAppMintInstallationLimit, KeyRatelimitAppMintInstallationWindow} {
		_, ok := Lookup(k)
		assert.True(t, ok, k)
	}
}
