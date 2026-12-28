// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStreamEntries(t *testing.T) {
	for _, c := range []struct {
		key           string
		def, min, max int64
	}{
		{KeyStreamPollSeconds, 5, 1, 3600},
		{KeyStreamBatchMaxEvents, 100, 1, 1000},
		{KeyStreamBatchMaxBytes, 1048576, 1024, 16777216},
		{KeyStreamTimeoutSeconds, 10, 1, 120},
		{KeyStreamRetryBaseSeconds, 10, 1, 3600},
		{KeyStreamRetryMaxSeconds, 3600, 1, 86400},
		{KeyStreamPauseAfterFailures, 20, 1, 1000},
		{KeyStreamPauseBufferHours, 168, 1, 8760},
		{KeyStreamMaxReceivers, 5, 0, 100},
	} {
		e, ok := Lookup(c.key)
		require.True(t, ok, c.key)
		assert.Len(t, strings.Split(c.key, "."), 2, c.key)
		assert.Equal(t, c.def, e.Default(), c.key)
		assert.Equal(t, c.min, e.Min, c.key)
		assert.Equal(t, c.max, e.Max, c.key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, c.key)
		assert.False(t, e.Lockable, c.key)
		assert.False(t, e.AdminOnly, c.key)
		assert.Equal(t, KindLimit, e.Kind, c.key)
		assert.Equal(t, TypeInt, e.Type, c.key)
	}
}
