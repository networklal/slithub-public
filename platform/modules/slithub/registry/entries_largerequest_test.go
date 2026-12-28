// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry // slithub: BR-REPO-02-052

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLargeRequestEntries(t *testing.T) {
	for key, want := range map[string]struct{ def, min int64 }{
		KeyRatelimitLargeRequestBytes:  {20000000, 1},
		KeyRatelimitLargeRequestLimit:  {3, 0},
		KeyRatelimitLargeRequestWindow: {30, 1},
	} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.EqualValues(t, want.def, e.Default(), key)
		assert.EqualValues(t, want.min, e.Min, key)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes, key)
	}
}
