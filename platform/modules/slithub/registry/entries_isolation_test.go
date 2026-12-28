// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsolationEntryDefaultOff(t *testing.T) {
	e, ok := Lookup(KeySecuritySubdomainIsolation)
	require.True(t, ok)
	assert.Equal(t, false, e.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.True(t, e.AdminOnly)
	assert.False(t, e.Lockable)
	assert.Nil(t, e.Check, "the save check reads a file and the clock: it runs on writes only")
}
