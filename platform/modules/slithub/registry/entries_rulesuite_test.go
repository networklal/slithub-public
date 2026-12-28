// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRuleSuitesKeptEntry(t *testing.T) {
	e, ok := Lookup(KeyRepoRuleSuitesKept)
	require.True(t, ok)
	assert.Equal(t, KindLimit, e.Kind)
	assert.Equal(t, TypeInt, e.Type)
	assert.EqualValues(t, 10000, e.Default())
	assert.EqualValues(t, 100, e.Min)
	assert.EqualValues(t, 1000000, e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	_, err := Validate(e, ScopeInstance, int64(99))
	assert.Error(t, err)
	_, err = Validate(e, ScopeInstance, int64(100))
	assert.NoError(t, err)
}
