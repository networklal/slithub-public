// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRatelimitListCheck covers the input rules of the S3 list entries (BR-PLANS-06-008, D9, D10).
func TestRatelimitListCheck(t *testing.T) {
	val := func(key string, v any) error {
		e, ok := Lookup(key)
		require.True(t, ok)
		_, err := Validate(e, ScopeInstance, v)
		return err
	}
	assert.ErrorContains(t, val(KeyRatelimitAuthAllowlist, "10.0.0.0"), "rule cidr: ")
	assert.ErrorContains(t, val(KeyRatelimitAuthAllowlist, "10.0.0.0/8,x"), "rule cidr: ")
	assert.NoError(t, val(KeyRatelimitAuthAllowlist, "10.0.0.0/8, ::1/128"))
	assert.NoError(t, val(KeyRatelimitAuthAllowlist, ""))

	assert.ErrorContains(t, val(KeyRatelimitProtectedPaths, "user/login"), "rule path: ")
	assert.ErrorContains(t, val(KeyRatelimitProtectedPaths, "/user/login,api"), "rule path: ")
	assert.NoError(t, val(KeyRatelimitProtectedPaths, "/user/login, /api/v1/users"))
}
