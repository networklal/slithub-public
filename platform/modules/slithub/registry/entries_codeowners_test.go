// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodeownersAutoRequestEntry(t *testing.T) {
	e, ok := Lookup(KeyCodeownersAutoRequest)
	require.True(t, ok)
	assert.Equal(t, KindSwitch, e.Kind)
	assert.Equal(t, TypeBool, e.Type)
	assert.Equal(t, true, e.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}, e.Scopes)
	assert.True(t, e.Copied)
	assert.True(t, e.Lockable)
}
