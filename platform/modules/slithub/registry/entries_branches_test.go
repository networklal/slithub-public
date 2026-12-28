// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBranchesStaleMonthsEntry(t *testing.T) {
	e, ok := Lookup(KeyBranchesStaleMonths)
	require.True(t, ok)
	assert.Equal(t, "branches.stale_months", e.Key)
	assert.Equal(t, KindLimit, e.Kind)
	assert.Equal(t, TypeInt, e.Type)
	assert.Equal(t, int64(3), e.Default())
	assert.EqualValues(t, 1, e.Min)
	assert.EqualValues(t, 120, e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.False(t, e.Lockable)
}
