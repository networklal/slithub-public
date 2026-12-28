// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeQueueEntries(t *testing.T) {
	e, ok := Lookup(KeyMergeQueueMaxEntries)
	require.True(t, ok)
	assert.Equal(t, KindLimit, e.Kind)
	assert.Equal(t, int64(50), e.Default())
	assert.Equal(t, int64(1), e.Min)
	assert.Equal(t, int64(500), e.Max)

	e, ok = Lookup(KeyAutomergeEnabled)
	require.True(t, ok)
	assert.Equal(t, KindSwitch, e.Kind)
	assert.Equal(t, true, e.Default())
	assert.True(t, e.Copied)
	assert.True(t, e.Lockable)
}
