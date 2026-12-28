// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGroupsEntries(t *testing.T) {
	e, ok := Lookup(KeyGroupsDeletionRetentionDays)
	require.True(t, ok)
	assert.Equal(t, int64(30), e.Default())
	assert.Equal(t, int64(0), e.Min)
	assert.Equal(t, int64(365), e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg}, e.Scopes)
	assert.True(t, e.Lockable)
	assert.True(t, e.AdminOnly)
	assert.Len(t, strings.Split(e.Key, "."), 2)
}

func TestGroupsTransferStaleMinutes(t *testing.T) {
	e, ok := Lookup(KeyGroupsTransferStaleMinutes)
	require.True(t, ok)
	assert.Equal(t, int64(15), e.Default())
	assert.Equal(t, int64(1), e.Min)
	assert.Equal(t, int64(1440), e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.False(t, e.Lockable)
	assert.True(t, e.AdminOnly)
}
