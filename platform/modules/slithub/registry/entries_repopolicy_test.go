// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReposEntries(t *testing.T) {
	for key, want := range map[string]struct {
		def       any
		enum      []string
		adminOnly bool
	}{
		KeyReposVisibilityChange:      {ReposOwnersRepoAdmins, []string{ReposOwners, ReposOwnersRepoAdmins}, false},
		KeyReposDeleteTransfer:        {ReposOwners, []string{ReposOwners, ReposRepoAdmins}, false},
		KeyReposDeletionRetentionDays: {int64(30), nil, true},
	} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, want.def, e.Default(), key)
		assert.Equal(t, want.enum, e.Enum, key)
		assert.Equal(t, want.adminOnly, e.AdminOnly, key)
		assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg}, e.Scopes, key)
		assert.True(t, e.Lockable, key)
		assert.Len(t, strings.Split(e.Key, "."), 2, key)
	}
	e, _ := Lookup(KeyReposDeletionRetentionDays)
	assert.Equal(t, int64(1), e.Min)
	assert.Equal(t, int64(90), e.Max)
}

func TestReposTransferConfirmHours(t *testing.T) {
	e, ok := Lookup(KeyReposTransferConfirmHours)
	require.True(t, ok)
	assert.Equal(t, int64(24), e.Default())
	assert.Equal(t, int64(1), e.Min)
	assert.Equal(t, int64(168), e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.True(t, e.AdminOnly)
	assert.Equal(t, KindLimit, e.Kind)
}
