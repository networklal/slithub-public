// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestErasureEntries(t *testing.T) {
	for _, c := range []struct {
		key           string
		def, min, max int64
	}{
		{KeyErasureSelfGraceDays, 0, 0, 30},
		{KeyErasureRedactBatchSize, 500, 10, 10000},
	} {
		e, ok := Lookup(c.key)
		require.True(t, ok, c.key)
		assert.Equal(t, c.def, e.Default(), c.key)
		assert.Equal(t, c.min, e.Min, c.key)
		assert.Equal(t, c.max, e.Max, c.key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, c.key)
		assert.False(t, e.Lockable, c.key)
		assert.False(t, e.AdminOnly, c.key)
		assert.Equal(t, KindLimit, e.Kind, c.key)
	}
}
