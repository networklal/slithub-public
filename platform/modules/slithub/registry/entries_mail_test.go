// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInboundRequireTLSDefaultOn(t *testing.T) {
	e, ok := Lookup(KeyMailInboundRequireTLS)
	require.True(t, ok)
	assert.Equal(t, true, e.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.True(t, e.AdminOnly)
	assert.False(t, e.Lockable)
}
