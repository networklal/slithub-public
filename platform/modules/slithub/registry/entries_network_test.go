// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNetworkEntries checks the nine API principal limit entries of S47b section 3.2.
func TestNetworkEntries(t *testing.T) {
	defaults := map[string]any{
		KeyRatelimitAPIAnonPerHour:            int64(0),
		KeyRatelimitAPIUserPerHour:            int64(0),
		KeyRatelimitAPIJobPerHour:             int64(0),
		KeyRatelimitAPIInstallationMin:        int64(0),
		KeyRatelimitAPIInstallationStep:       int64(50),
		KeyRatelimitAPIInstallationFree:       int64(20),
		KeyRatelimitAPIInstallationCap:        int64(12500),
		KeyRatelimitAPIInstallationRaisedCap:  int64(15000),
		KeyRatelimitAPIInstallationRaisedApps: "",
	}
	for key, def := range defaults {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, def, e.Default(), key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
		assert.True(t, e.AdminOnly, key)
		assert.False(t, e.Lockable, key)
		assert.False(t, e.Soft, key)
		assert.False(t, e.LogOnly, key)
	}
}

// TestNetworkEntriesAppIDs covers the app ID list rule of S47b section 3.2.
func TestNetworkEntriesAppIDs(t *testing.T) {
	val := func(v any) error {
		e, ok := Lookup(KeyRatelimitAPIInstallationRaisedApps)
		require.True(t, ok)
		_, err := Validate(e, ScopeInstance, v)
		return err
	}
	assert.NoError(t, val(""))
	assert.NoError(t, val("1, 25"))
	assert.ErrorContains(t, val("1,x"), "rule app_ids: x is not an app ID")
	assert.ErrorContains(t, val("0"), "rule app_ids: 0 is not an app ID")
	assert.ErrorContains(t, val("-3"), "rule app_ids: -3 is not an app ID")
}
