// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package markup holds the slithub steps of Markdown rendering: the highlight limit for fenced code blocks
// (BR-COLLAB-01-011) and script stripping in post-processing (BR-COLLAB-01-017).
package markup

import (
	"bytes"
	"regexp"

	"golang.org/x/net/html"
)

// maxStripPasses bounds the passes of StripScripts (SEC-05, R9/A-50: a fixed code bound, not an operator setting; a
// variable only so that a Go test can lower it).
var maxStripPasses = 8

var (
	scriptStart = regexp.MustCompile(`(?i)<script`)
	// an unfinished script tag at the end of input: "<script" followed by whitespace, "/" or nothing
	unfinishedScript = regexp.MustCompile(`(?is)^<script(?:[\s/].*)?$`)
)

// StripScripts removes every script element with its content from rendered HTML, before post-processing escapes
// "<script" to text. It reads tokens, so a comment or an attribute value that holds "<script" is kept whole.
func StripScripts(b []byte) []byte {
	b = bytes.ReplaceAll(b, []byte{0}, nil)
	if !scriptStart.Match(b) {
		return b
	}
	for range maxStripPasses {
		out := stripPass(b)
		if bytes.Equal(out, b) {
			return out
		}
		b = out
	}
	// still changing after the last pass: what is left is escaped to text, as the tag cleaner does
	return scriptStart.ReplaceAll(b, []byte("&lt;script"))
}

func stripPass(b []byte) []byte {
	z := html.NewTokenizer(bytes.NewReader(b))
	out := make([]byte, 0, len(b))
	dropText := false
	for {
		tt := z.Next()
		raw := append([]byte(nil), z.Raw()...) // copy first: TagName lowercases the buffer in place
		switch tt {
		case html.ErrorToken:
			if !unfinishedScript.Match(raw) {
				out = append(out, raw...)
			}
			return out
		case html.StartTagToken, html.SelfClosingTagToken:
			if name, _ := z.TagName(); string(name) == "script" {
				dropText = true
				continue
			}
		case html.EndTagToken:
			if name, _ := z.TagName(); string(name) == "script" {
				dropText = false
				continue
			}
		case html.TextToken:
			if dropText {
				dropText = false
				continue
			}
		}
		dropText = false
		out = append(out, raw...)
	}
}
