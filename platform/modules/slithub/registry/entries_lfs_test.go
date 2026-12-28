// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLFSEnabledEntry(t *testing.T) {
	e, ok := Lookup(KeyLFSEnabled)
	require.True(t, ok)
	assert.Equal(t, true, e.Default())
	assert.Equal(t, []ScopeKind{ScopeOrg, ScopeRepo}, e.Scopes)
	assert.True(t, e.Lockable)
	assert.True(t, e.OwnerLockable)
	assert.True(t, e.RepoAdmins)
	assert.False(t, e.Copied)

	Replace([]Value{{ScopeKind: ScopeOrg, ScopeID: 3, Key: KeyLFSEnabled, Value: false}})
	defer Replace(nil)
	assert.Equal(t, false, Resolve(KeyLFSEnabled, Scope{Kind: ScopeRepo, ID: 5, OrgID: 3}).Value, "an organisation row cascades")
}

func TestLFSForkMaxObjectsEntry(t *testing.T) {
	e, ok := Lookup(KeyLFSForkMaxObjects)
	require.True(t, ok)
	assert.EqualValues(t, 100000, e.Default())
	assert.EqualValues(t, 1, e.Min)
	assert.EqualValues(t, 100000000, e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.True(t, e.AdminOnly)
}
