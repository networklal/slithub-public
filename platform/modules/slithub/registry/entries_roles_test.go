// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRolesEntries(t *testing.T) {
	for key, scopes := range map[string][]ScopeKind{
		KeyRolesOrgMax:      {ScopeInstance, ScopeOrg},
		KeyRolesInstanceMax: {ScopeInstance},
		KeyRolesRepoMax:     {ScopeInstance, ScopeRepo},
	} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, int64(20), e.Default(), key)
		assert.Equal(t, int64(1), e.Min, key)
		assert.Equal(t, int64(1000), e.Max, key)
		assert.Equal(t, scopes, e.Scopes, key)
		assert.True(t, e.AdminOnly, key)
		assert.Len(t, strings.Split(key, "."), 2)
	}
}
