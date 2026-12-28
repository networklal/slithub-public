// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package pushwarn carries pre-receive warnings from the server to the hook client (S3 D12, BR-PLANS-06-017).
package pushwarn

import (
	"fmt"
	"io"
	"strings"
)

// Prefix starts each warning line after the "ok" of the pre-receive answer.
const Prefix = "slithub-warning: "

// Format gives the lines to append to "ok": one "\n<Prefix><warning>" per warning.
func Format(warnings []string) string {
	var b strings.Builder
	for _, w := range warnings {
		b.WriteString("\n" + Prefix + w)
	}
	return b.String()
}

// Print writes "warning: <text>" for each warning line of a pre-receive answer; "ok" alone prints nothing.
func Print(w io.Writer, text string) {
	for line := range strings.SplitSeq(text, "\n") {
		if rest, ok := strings.CutPrefix(line, Prefix); ok {
			_, _ = fmt.Fprintln(w, "warning: "+rest)
		}
	}
}
