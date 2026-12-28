// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"io"
	"strings"
	"testing"

	"gitea.dev/modules/markup"
	"gitea.dev/modules/markup/markdown"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReadmeOutlineData: the outline of the page is the renderer's heading list, only in its sidebar mode.
func TestReadmeOutlineData(t *testing.T) {
	render := func(src string) *markup.RenderContext {
		rctx := markup.NewTestRenderContext().WithRelativePath("README.md").WithEnableHeadingIDGeneration(true) // as repository files
		require.NoError(t, markdown.Render(rctx, strings.NewReader(src), io.Discard))
		return rctx
	}
	const headings = "# One\n\n## Two\n\n<h2>Three</h2>\n"
	rctx := render(headings)
	assert.Equal(t, markup.TocShowInSidebar, rctx.TocShowInSection)
	require.Len(t, rctx.TocHeadingItems, 3)
	for _, item := range rctx.TocHeadingItems {
		assert.True(t, strings.HasPrefix(item.AnchorID, "user-content-"), item.AnchorID)
	}
	assert.NotEqual(t, markup.TocShowInSidebar, render("---\ninclude_toc: false\n---\n\n"+headings).TocShowInSection)
	assert.NotEqual(t, markup.TocShowInSidebar, render("---\ninclude_toc: main\n---\n\n"+headings).TocShowInSection)
}
