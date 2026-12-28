// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry // slithub: BR-COLLAB-02-001

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConversationEntries(t *testing.T) {
	for _, c := range []struct {
		key           string
		def, low, top int64
	}{{KeyCommentReplyWindow, 0, 0, 3650}, {KeyCommentMaxPerObject, 5000, 1, 1000000}} {
		e, ok := Lookup(c.key)
		require.True(t, ok, c.key)
		assert.Equal(t, KindLimit, e.Kind)
		assert.Equal(t, TypeInt, e.Type)
		assert.Equal(t, c.def, e.Default())
		assert.Equal(t, c.low, e.Min)
		assert.Equal(t, c.top, e.Max)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
		assert.True(t, e.AdminOnly)
	}
}
