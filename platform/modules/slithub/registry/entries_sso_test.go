// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSSOEntries(t *testing.T) {
	e, ok := Lookup(KeySSOEnforceRetentionDays)
	require.True(t, ok)
	assert.Equal(t, int64(90), e.Default())
	assert.Equal(t, int64(1), e.Min)
	assert.Equal(t, int64(3650), e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.True(t, e.AdminOnly)
	assert.False(t, e.Lockable)
	for _, k := range IdPOnlyKeys {
		e, ok := Lookup(k)
		require.True(t, ok, k)
		assert.Equal(t, false, e.Default(), k)
		assert.Equal(t, TypeBool, e.Type, k)
		assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg}, e.Scopes, k)
		assert.False(t, e.AdminOnly, k)
		assert.False(t, e.Lockable, k)
	}
}
