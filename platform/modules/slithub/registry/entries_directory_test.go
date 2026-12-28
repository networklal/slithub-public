// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLDAPEntries(t *testing.T) {
	cases := []struct {
		key        string
		def        int64
		minV, maxV int64
	}{
		{KeyLDAPTimeoutSeconds, 10, 1, 300},
		{KeyLDAPNestedGroupDepth, 5, 1, 20},
	}
	for _, c := range cases {
		e, ok := Lookup(c.key)
		require.True(t, ok, c.key)
		assert.Equal(t, c.def, e.Default(), c.key)
		assert.Equal(t, c.minV, e.Min, c.key)
		assert.Equal(t, c.maxV, e.Max, c.key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, c.key)
		assert.False(t, e.Lockable, c.key)
		assert.True(t, e.AdminOnly, c.key)
	}
}
