// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttributionEntries(t *testing.T) {
	e, ok := Lookup(KeyAuditGitEvents)
	require.True(t, ok)
	assert.Equal(t, false, e.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}, e.Scopes)
	assert.True(t, e.Lockable)
	assert.True(t, e.AdminOnly)

	e, ok = Lookup(KeyAuditGitRetentionDays)
	require.True(t, ok)
	assert.Equal(t, int64(7), e.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	_, err := Validate(e, ScopeInstance, int64(3651))
	assert.ErrorContains(t, err, "rule max")

	e, ok = Lookup(KeyAuthOrgTwofactorNoncompliance)
	require.True(t, ok)
	assert.Equal(t, NoncomplianceBlock, e.Default())
	assert.Equal(t, []ScopeKind{ScopeOrg}, e.Scopes)
	assert.False(t, e.AdminOnly)
	_, err = Validate(e, ScopeOrg, NoncomplianceRemove)
	assert.NoError(t, err)
	_, err = Validate(e, ScopeOrg, "kick")
	assert.Error(t, err)

	e, ok = Lookup(KeyAuthOrgTwofactorSweepSeconds)
	require.True(t, ok)
	assert.Equal(t, int64(10), e.Default())
	_, err = Validate(e, ScopeInstance, int64(4))
	assert.ErrorContains(t, err, "rule min")
}
