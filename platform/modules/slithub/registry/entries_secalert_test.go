// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecretAlertsEntries(t *testing.T) {
	e, ok := Lookup(KeySecretAlertsPushMax)
	require.True(t, ok)
	assert.Equal(t, int64(100), e.Default())
	assert.Equal(t, int64(1), e.Min)
	assert.Equal(t, int64(10000), e.Max)
	assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
	assert.Equal(t, KindLimit, e.Kind)
	assert.Equal(t, TypeInt, e.Type)
	assert.True(t, e.AdminOnly)
	assert.False(t, e.Lockable)
	_, err := Validate(e, ScopeInstance, int64(0))
	assert.Error(t, err)
	_, err = Validate(e, ScopeInstance, int64(10001))
	assert.Error(t, err)
}
