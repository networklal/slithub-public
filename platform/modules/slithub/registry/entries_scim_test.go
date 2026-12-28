// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSCIMEntries(t *testing.T) {
	defaults := map[string]any{
		KeySCIMVerifiedDomains: "", KeySCIMUsernameMaxLength: int64(39), KeySCIMSuffixTries: int64(4),
		KeySCIMTokenDays: int64(365), KeySCIMPageMax: int64(100), KeyRatelimitSCIMAPILimit: int64(600), KeyRatelimitSCIMAPIWindow: int64(60),
	}
	for k, want := range defaults {
		e, ok := Lookup(k)
		require.True(t, ok, k)
		assert.Equal(t, want, e.Default(), k)
	}
	e, _ := Lookup(KeySCIMVerifiedDomains)
	assert.True(t, e.AdminOnly)
	_, err := Validate(e, ScopeInstance, "a@b.test")
	assert.ErrorContains(t, err, "rule domain")
	_, err = Validate(e, ScopeInstance, "verified-scim.test,example.org")
	assert.NoError(t, err)
	e, _ = Lookup(KeySCIMUsernameMaxLength)
	_, err = Validate(e, ScopeInstance, int64(41))
	assert.ErrorContains(t, err, "rule max")
}
