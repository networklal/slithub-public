// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMirrorRepoEntry(t *testing.T) {
	m, ok := Lookup(KeyMirrorRepoEnabled)
	require.True(t, ok)
	assert.Equal(t, false, m.Default())
	assert.Equal(t, []ScopeKind{ScopeRepo}, m.Scopes)
	assert.True(t, m.AdminOnly)
	assert.False(t, m.Lockable)
}
