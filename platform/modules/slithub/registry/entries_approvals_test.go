// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestApprovalEntries(t *testing.T) {
	for key, def := range map[string]bool{KeyApprovalsPreventAuthor: true, KeyApprovalsKeepOnPush: false} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, KindSwitch, e.Kind)
		assert.Equal(t, TypeBool, e.Type)
		assert.Equal(t, def, e.Default(), key)
		assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}, e.Scopes)
		assert.True(t, e.Copied)
		assert.True(t, e.Lockable)
		assert.True(t, e.OwnerLockable, key)
	}
	e, ok := Lookup(KeyApprovalsRuleMaxRequired)
	require.True(t, ok)
	assert.Equal(t, KindLimit, e.Kind)
	assert.Equal(t, int64(100), e.Default())
	assert.Equal(t, int64(0), e.Min)
	assert.Equal(t, int64(100), e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.True(t, e.AdminOnly)
	assert.False(t, e.Lockable)
}
