// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOutsideEntries(t *testing.T) {
	e, ok := Lookup(KeyOutsideSnapshotDays)
	require.True(t, ok)
	assert.Equal(t, int64(90), e.Default())
	assert.Equal(t, int64(1), e.Min)
	assert.Equal(t, int64(3650), e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.False(t, e.Lockable)
	assert.True(t, e.AdminOnly)
}
