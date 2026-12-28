// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package readme

import (
	"strings"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHead(t *testing.T) {
	for _, c := range []struct {
		in, want  string
		limit     int64
		truncated bool
	}{
		{"abc\n", "abc\n", 10, false},
		{"abcd", "abcd", 4, false},
		{"one\ntwo\nthree", "one\ntwo\n", 10, true},
		{"abé!", "ab", 3, true},
		{"abé!", "abé", 4, true},
		{"ab\xff\xfe\xfd", "ab\xff\xfe", 4, true},
	} {
		head, truncated, err := Head(strings.NewReader(c.in), c.limit)
		require.NoError(t, err)
		assert.Equal(t, c.want, string(head), "%q at %d", c.in, c.limit)
		assert.Equal(t, c.truncated, truncated, "%q at %d", c.in, c.limit)
	}
}

func TestLimit(t *testing.T) {
	assert.EqualValues(t, 512000, Limit())
	// the largest limit an administrator may set equals the display maximum: a README of that size is not "too large"
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyReadmeRenderMaxKiB, Value: int64(8192)}})
	defer registry.Replace(nil)
	largest := Limit()
	assert.EqualValues(t, 8192*1024, largest)
	assert.False(t, TooLarge(largest, setting.UI.MaxDisplayFileSize))
	assert.False(t, TooLarge(largest*2, setting.UI.MaxDisplayFileSize), "a longer README is truncated, not refused")
	assert.True(t, TooLarge(largest, largest-1))
	head, truncated, err := Head(strings.NewReader(strings.Repeat("a", int(largest))), largest)
	require.NoError(t, err)
	assert.False(t, truncated)
	assert.Len(t, head, int(largest))
}
