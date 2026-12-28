// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadmeRenderEntry(t *testing.T) {
	e, ok := Lookup(KeyReadmeRenderMaxKiB)
	require.True(t, ok)
	assert.Equal(t, int64(500), e.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.Equal(t, int64(1), e.Min)
	assert.Equal(t, int64(8192), e.Max)
	assert.True(t, e.AdminOnly)
}
