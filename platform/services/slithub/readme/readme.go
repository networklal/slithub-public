// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package readme bounds how much of a README is rendered (contract W18-REPO0407 D8, BR-REPO-04-008).
package readme

import (
	"bytes"
	"io"
	"unicode/utf8"

	"gitea.dev/modules/slithub/registry"
)

// Limit is the number of bytes of a README that are rendered.
func Limit() int64 {
	return registry.Int(registry.KeyReadmeRenderMaxKiB, registry.Scope{Kind: registry.ScopeInstance}) * 1024
}

// TooLarge tells that a README of size bytes is not shown at all: even its rendered part is over displayMax.
func TooLarge(size, displayMax int64) bool {
	return min(size, Limit()) > displayMax
}

// Head reads r up to limit bytes. A longer input is cut at the last line end inside the limit, or, without one, at the
// last complete UTF-8 character, and truncated is true.
func Head(r io.Reader, limit int64) (head []byte, truncated bool, err error) {
	head, err = io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(head)) <= limit {
		return head, false, err
	}
	head = head[:limit]
	if i := bytes.LastIndexByte(head, '\n'); i >= 0 {
		return head[:i+1], true, err
	}
	// drop a character that the limit split; input that is not UTF-8 stays as it is
	for i := len(head) - 1; i >= 0 && i >= len(head)-utf8.UTFMax; i-- {
		if utf8.RuneStart(head[i]) {
			if !utf8.FullRune(head[i:]) {
				head = head[:i]
			}
			break
		}
	}
	return head, true, err
}
