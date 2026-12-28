// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPullsTemplateCommitLimit(t *testing.T) {
	e, ok := Lookup(KeyPullsTemplateCommitLimit)
	require.True(t, ok)
	assert.Equal(t, KindLimit, e.Kind)
	assert.Equal(t, int64(100), e.Default())
	for _, v := range []int64{1, 1000} {
		_, err := Validate(e, ScopeInstance, v)
		require.NoError(t, err)
	}
	_, err := Validate(e, ScopeInstance, int64(0))
	require.ErrorContains(t, err, "rule min")
	_, err = Validate(e, ScopeInstance, int64(1001))
	require.ErrorContains(t, err, "rule max")
}
