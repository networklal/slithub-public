// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecondaryCostEntries(t *testing.T) {
	inst := Scope{Kind: ScopeInstance}
	for key, def := range map[string]int64{
		KeyRatelimitEndpointPointsLimit:  900,
		KeyRatelimitEndpointPointsWindow: 60,
		KeyRatelimitWritePoints:          5,
		KeyRatelimitCPUTimeLimit:         90000,
		KeyRatelimitCPUTimeWindow:        60,
	} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Len(t, strings.Split(key, "."), 2, key)
		assert.Equal(t, KindLimit, e.Kind, key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
		assert.False(t, e.Lockable, key)
		assert.False(t, e.AdminOnly, key)
		assert.Equal(t, def, Int(key, inst), key)
	}
}
