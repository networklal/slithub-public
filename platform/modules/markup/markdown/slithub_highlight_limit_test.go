// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package markdown_test

import (
	"testing"

	"gitea.dev/modules/markup"
	"gitea.dev/modules/markup/markdown"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRenderHighlightLimit: BR-COLLAB-01-011, a fenced block over markup.highlight_max_bytes is plain with a notice.
func TestRenderHighlightLimit(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyMarkupHighlightMaxBytes, Value: int64(16)}})

	small, err := markdown.RenderString(markup.NewTestRenderContext(), "```go\nvar a = 1\n```\n") // 10 bytes
	require.NoError(t, err)
	assert.Contains(t, string(small), "<span")
	assert.NotContains(t, string(small), "highlighting is skipped")

	big, err := markdown.RenderString(markup.NewTestRenderContext(), "```go\nvar abcdefg = 12345\n```\n") // 23 bytes
	require.NoError(t, err)
	assert.Contains(t, string(big), "code-block-container")
	assert.NotContains(t, string(big), "<span")
	assert.Contains(t, string(big), "Syntax highlighting is skipped for this code block: it is larger than 16 bytes.")
	assert.Contains(t, string(big), "var abcdefg = 12345")
}
