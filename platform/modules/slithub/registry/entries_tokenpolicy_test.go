// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenPolicyEntries(t *testing.T) {
	defaults := map[string]any{
		KeyTokenAuthDisabled: false, KeyTokenPolicyManagedUsers: false,
		KeyTokenRestrictionRepos: int64(100), KeyResourceTokenDefaultDays: int64(30),
	}
	for _, k := range TokenPolicyKeys {
		defaults[k] = TokenPolicyLowerDecides
	}
	for key, def := range defaults {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Len(t, strings.Split(key, "."), 2, key)
		assert.Equal(t, def, e.Default(), key)
		_, err := Validate(e, ScopeInstance, e.Default())
		assert.NoError(t, err, key)
	}
	e, _ := Lookup(KeyTokenPolicyPersonal)
	_, err := Validate(e, ScopeOrg, TokenPolicyBlocked)
	assert.NoError(t, err)
	_, err = Validate(e, ScopeOrg, "nope")
	assert.Error(t, err)
	e, _ = Lookup(KeyTokenAuthDisabled)
	assert.True(t, e.AdminOnly)
	assert.False(t, e.AllowsScope(ScopeOrg))
	e, _ = Lookup(KeyTokenRestrictionRepos)
	_, err = Validate(e, ScopeInstance, int64(0))
	assert.ErrorContains(t, err, "rule min")
}
