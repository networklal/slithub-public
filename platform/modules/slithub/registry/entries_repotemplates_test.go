// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuiltinTemplatesEntry(t *testing.T) {
	e, ok := Lookup(KeyReposBuiltinTemplates)
	require.True(t, ok)
	assert.Equal(t, true, e.Default())
	assert.True(t, e.CanLockAt(ScopeInstance))
	assert.True(t, e.CanLockAt(ScopeOrg), "an owner enforces it for subgroups")
	assert.False(t, e.Copied)
}
