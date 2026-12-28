// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeEntries(t *testing.T) {
	e, ok := Lookup(KeyMergeThreadsResolved)
	require.True(t, ok)
	assert.Equal(t, KindSwitch, e.Kind)
	assert.Equal(t, TypeBool, e.Type)
	assert.Equal(t, false, e.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}, e.Scopes)
	assert.True(t, e.Copied)
	assert.True(t, e.Lockable)
	assert.True(t, e.OwnerLockable)
}

func TestMergePipelineEntries(t *testing.T) {
	for _, key := range []string{KeyMergePipelineRequired, KeyMergeSkippedPipelinePasses} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, TypeBool, e.Type, key)
		assert.Equal(t, false, e.Default(), key)
		assert.Equal(t, []ScopeKind{ScopeOrg}, e.Scopes, key)
		assert.False(t, e.Lockable, key)
		assert.False(t, e.Copied, key)
		assert.True(t, e.RootOnly, key)
	}
}
