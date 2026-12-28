// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSnippetEntries(t *testing.T) {
	def, ok := Lookup(KeySnippetsDefaultVisibility)
	require.True(t, ok)
	assert.Equal(t, "private", def.Default())
	assert.Equal(t, []string{"private", "unlisted", "internal"}, def.Enum)
	assert.Equal(t, []ScopeKind{ScopeInstance}, def.Scopes)
	assert.True(t, def.AdminOnly)
	_, err := Validate(def, ScopeInstance, "public")
	assert.ErrorContains(t, err, "rule enum")

	unlist, ok := Lookup(KeySnippetsUnlistListed)
	require.True(t, ok)
	assert.Equal(t, KindSwitch, unlist.Kind)
	assert.Equal(t, false, unlist.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance}, unlist.Scopes)
	assert.True(t, unlist.AdminOnly)
}

func TestSnippetMaxSizeEntry(t *testing.T) {
	size, ok := Lookup(KeySnippetsMaxSizeMB)
	require.True(t, ok)
	assert.EqualValues(t, 50, size.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance}, size.Scopes)
	assert.True(t, size.AdminOnly)
}
