// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReviewMaxRangeLinesEntry(t *testing.T) {
	e, ok := Lookup(KeyReviewMaxRangeLines)
	require.True(t, ok)
	assert.Equal(t, KindLimit, e.Kind)
	assert.Equal(t, TypeInt, e.Type)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.True(t, e.AdminOnly)
	assert.EqualValues(t, 201, e.Default())
	assert.EqualValues(t, 1, e.Min)
	assert.EqualValues(t, 10000, e.Max)
}
