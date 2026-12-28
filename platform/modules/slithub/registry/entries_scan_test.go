// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScanEntries(t *testing.T) {
	for key, want := range map[string][3]int64{KeyScanMaxSARIFMB: {10, 1, 100}, KeyScanMaxResults: {5000, 1, 25000}} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, want[0], e.Default(), key)
		assert.Equal(t, want[1], e.Min, key)
		assert.Equal(t, want[2], e.Max, key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
		assert.True(t, e.AdminOnly, key)
		_, err := Validate(e, ScopeInstance, want[2]+1)
		assert.Error(t, err, key)
	}
}
