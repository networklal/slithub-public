// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSearchEntries(t *testing.T) {
	for key, want := range map[string][3]int64{KeySearchMinQueryLength: {2, 1, 20}, KeySearchMaxRepositories: {10000, 1, 30000}} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, want, [3]int64{e.Default().(int64), e.Min, e.Max}, key)
		assert.True(t, e.AdminOnly, key)
	}
}
