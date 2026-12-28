// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMarkupEntries: contract W18-COLLAB0105 D3.
func TestMarkupEntries(t *testing.T) {
	e, ok := Lookup(KeyMarkupHighlightMaxBytes)
	require.True(t, ok)
	assert.Equal(t, "markup.highlight_max_bytes", e.Key)
	assert.Equal(t, "bytes", e.Unit)
	assert.Equal(t, KindLimit, e.Kind)
	assert.Equal(t, TypeInt, e.Type)
	assert.Equal(t, int64(1048576), e.Default())
	assert.Equal(t, int64(1), e.Min)
	assert.Equal(t, int64(8388608), e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.False(t, e.Lockable)
	assert.False(t, e.Copied)
	assert.False(t, e.AdminOnly)
	assert.NotEmpty(t, e.Description)
	_, err := Validate(e, ScopeInstance, int64(8388609))
	require.Error(t, err)
	_, err = Validate(e, ScopeInstance, int64(0))
	require.Error(t, err)
	_, err = Validate(e, ScopeInstance, int64(256))
	require.NoError(t, err)
}
