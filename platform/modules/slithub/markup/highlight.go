// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package markup

import (
	"strconv"
	"strings"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/translation"

	"github.com/yuin/goldmark/ast"
)

// NoticeKey is the locale key of the notice shown before a fenced block that is too large to highlight.
const NoticeKey = "slithub.markup.highlight_skipped"

// LimitHighlight replaces each fenced code block whose content is larger than the instance limit
// markup.highlight_max_bytes with a plain code block, and puts a notice paragraph before it (BR-COLLAB-01-011).
func LimitHighlight(ctx interface{ Value(key any) any }, doc *ast.Document, source []byte) {
	limit := registry.Int(registry.KeyMarkupHighlightMaxBytes, registry.Scope{Kind: registry.ScopeInstance})
	var big []*ast.FencedCodeBlock
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if fcb, ok := n.(*ast.FencedCodeBlock); ok && entering {
			size := 0
			lines := fcb.Lines()
			for i := 0; i < lines.Len(); i++ {
				seg := lines.At(i)
				size += seg.Len()
			}
			if int64(size) > limit {
				big = append(big, fcb)
			}
		}
		return ast.WalkContinue, nil
	})
	if len(big) == 0 {
		return
	}
	notice := noticeText(ctx, limit)
	for _, fcb := range big {
		parent := fcb.Parent()
		plain := ast.NewCodeBlock()
		plain.SetLines(fcb.Lines())
		p := ast.NewParagraph()
		p.AppendChild(p, ast.NewString([]byte(notice)))
		parent.InsertBefore(parent, fcb, p)
		parent.ReplaceChild(parent, fcb, plain)
	}
}

func noticeText(ctx interface{ Value(key any) any }, limit int64) string {
	if locale, ok := ctx.Value(translation.ContextKey).(translation.Locale); ok {
		if s := locale.TrString(NoticeKey, limit); !strings.Contains(s, "slithub.markup.") {
			return s
		}
	}
	return "Syntax highlighting is skipped for this code block: it is larger than " + strconv.FormatInt(limit, 10) + " bytes."
}
