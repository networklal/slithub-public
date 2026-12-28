// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestImportEntries(t *testing.T) {
	assert.Len(t, ImportSources, 11)
	for _, src := range ImportSources {
		e, ok := Lookup(KeyImportEnabled(src))
		require.True(t, ok, src)
		assert.Equal(t, KindSwitch, e.Kind)
		assert.Equal(t, TypeBool, e.Type)
		assert.Equal(t, true, e.Default())
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
		assert.True(t, e.AdminOnly)
		assert.False(t, e.Copied)
		assert.False(t, e.Lockable)
	}
	// reference of BR-MIG-01-013 Rule 2: 6 import starts per 60 s
	limit, ok := Lookup("ratelimit.repo_import_limit")
	require.True(t, ok)
	assert.EqualValues(t, 6, limit.Default())
	window, ok := Lookup("ratelimit.repo_import_window")
	require.True(t, ok)
	assert.EqualValues(t, 60, window.Default())
}
