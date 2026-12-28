// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenEntries(t *testing.T) {
	defaults := map[string]any{
		KeyTokenSAMaxLifetimeDays: int64(0), KeyTokenRecentIPCount: int64(5), KeyTokenIPRefreshSeconds: int64(60),
		KeyServiceAccountOwnerCreate: false, KeyServiceAccountTokenNoExpiry: false,
	}
	for key, def := range defaults {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Len(t, strings.Split(key, "."), 2, key)
		assert.Equal(t, def, e.Default(), key)
		_, err := Validate(e, ScopeInstance, e.Default())
		assert.NoError(t, err, key)
	}
	e, _ := Lookup(KeyTokenSAMaxLifetimeDays)
	_, err := Validate(e, ScopeOrg, int64(10))
	assert.NoError(t, err)
	_, err = Validate(e, ScopeInstance, int64(serviceAccountTokenLifetimeMaxDays+1))
	assert.ErrorContains(t, err, "rule max")
	e, _ = Lookup(KeyTokenRecentIPCount)
	_, err = Validate(e, ScopeInstance, int64(0))
	assert.ErrorContains(t, err, "rule min")
	e, _ = Lookup(KeyServiceAccountTokenNoExpiry)
	assert.True(t, e.AdminOnly, "D-49")
}
