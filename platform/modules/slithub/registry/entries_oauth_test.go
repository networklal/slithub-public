// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOAuthEntries(t *testing.T) {
	e, ok := Lookup(KeyOAuthTokensPerScope)
	require.True(t, ok)
	assert.Len(t, strings.Split(KeyOAuthTokensPerScope, "."), 2)
	assert.Equal(t, int64(10), e.Default())
	assert.True(t, e.AdminOnly)
	_, err := Validate(e, ScopeInstance, int64(0))
	assert.ErrorContains(t, err, "rule min")
	_, err = Validate(e, ScopeInstance, int64(1001))
	assert.ErrorContains(t, err, "rule max")
	_, err = Validate(e, ScopeInstance, int64(10))
	assert.NoError(t, err)
}
