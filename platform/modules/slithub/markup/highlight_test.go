// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package markup

import (
	"context"
	"strings"
	"testing"

	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

func parse(src string) (*ast.Document, []byte) {
	b := []byte(src)
	doc := goldmark.New().Parser().Parse(text.NewReader(b))
	return doc.(*ast.Document), b
}

func kinds(doc *ast.Document) []string {
	var ks []string
	for c := doc.FirstChild(); c != nil; c = c.NextSibling() {
		ks = append(ks, c.Kind().String())
	}
	return ks
}

func TestLimitHighlight(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyMarkupHighlightMaxBytes, Value: int64(10)}})
	ctx := context.Background()

	// 10 bytes stay, 11 bytes go
	doc, src := parse("```go\n123456789\n```\n")
	LimitHighlight(ctx, doc, src)
	assert.Equal(t, []string{"FencedCodeBlock"}, kinds(doc))

	doc, src = parse("```go\n1234567890\n```\n")
	LimitHighlight(ctx, doc, src)
	assert.Equal(t, []string{"Paragraph", "CodeBlock"}, kinds(doc))
	assert.Equal(t, "Syntax highlighting is skipped for this code block: it is larger than 10 bytes.", string(doc.FirstChild().FirstChild().(*ast.String).Value))
	cb := doc.LastChild()
	require.Equal(t, 1, cb.Lines().Len())
	seg := cb.Lines().At(0)
	assert.Equal(t, "1234567890\n", string(seg.Value(src)))

	// nested blocks: a list item and a blockquote
	doc, src = parse("- item\n\n  ```js\n  " + strings.Repeat("x", 20) + "\n  ```\n\n> ```js\n> " + strings.Repeat("y", 20) + "\n> ```\n")
	LimitHighlight(ctx, doc, src)
	fenced := 0
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if _, ok := n.(*ast.FencedCodeBlock); ok {
			fenced++
		}
		return ast.WalkContinue, nil
	})
	assert.Equal(t, 0, fenced)
}
