// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCredentialEntries(t *testing.T) {
	for key, want := range map[string][3]int64{
		KeyCredentialCountCap:      {10000, 1, 1000000},
		KeyCredentialBulkBatchSize: {100, 1, 1000},
	} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, want[0], e.Default(), key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
		assert.True(t, e.AdminOnly, key)
		assert.False(t, e.Lockable, key)
		_, err := Validate(e, ScopeInstance, want[1]-1)
		assert.ErrorContains(t, err, "rule min", key)
		_, err = Validate(e, ScopeInstance, want[2]+1)
		assert.ErrorContains(t, err, "rule max", key)
		_, err = Validate(e, ScopeInstance, want[2])
		assert.NoError(t, err, key)
	}
}
