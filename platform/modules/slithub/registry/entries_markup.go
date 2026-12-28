// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Markdown rendering limit of contract W18-COLLAB0105 D3 (BR-COLLAB-01-011).
const KeyMarkupHighlightMaxBytes = "markup.highlight_max_bytes"

func init() {
	register(
		&Entry{
			Key: KeyMarkupHighlightMaxBytes, Unit: "bytes", Kind: KindLimit, Type: TypeInt,
			Description: "Fenced code blocks in Markdown larger than this are shown without syntax highlighting, with a notice.",
			Default:     func() any { return int64(1048576) }, Min: 1, Max: 8388608,
			Scopes: []ScopeKind{ScopeInstance},
		},
	)
}
