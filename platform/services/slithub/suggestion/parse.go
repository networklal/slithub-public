// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package suggestion shows, applies and rejects suggested changes of code comments (contract W18-CR03a D10 to D12,
// BR-CR-03-004 and -005). It imports services/repository/files, so only routers import it.
package suggestion

import (
	"bytes"
	"regexp"
	"strings"

	issues_model "gitea.dev/models/issues"
	slithub_reviewcomment_model "gitea.dev/models/slithub/reviewcomment"
)

var fenceLine = regexp.MustCompile("^( {0,3})(`{3,}|~{3,})(.*)$")

// Parse returns the lines of the first suggestion block; a block inside another fenced block is not one.
func Parse(content string) (lines []string, ok bool) {
	var fence string
	var indent int
	var suggesting bool
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSuffix(line, "\r")
		m := fenceLine.FindStringSubmatch(line)
		if fence == "" {
			if m == nil || (m[2][0] == '`' && strings.Contains(m[3], "`")) {
				continue
			}
			fence, indent, suggesting = m[2], len(m[1]), strings.TrimSpace(m[3]) == "suggestion"
			continue
		}
		if m != nil && m[2][0] == fence[0] && len(m[2]) >= len(fence) && strings.TrimRight(m[3], " ") == "" {
			if suggesting {
				return lines, true
			}
			fence = ""
			continue
		}
		if suggesting {
			for n := 0; n < indent && strings.HasPrefix(line, " "); n++ {
				line = line[1:]
			}
			lines = append(lines, line)
		}
	}
	return nil, false
}

// IsSuggestion reports whether the comment holds a suggestion: a submitted new-side line comment that roots an
// anchored thread. Outdated comments still hold theirs.
func IsSuggestion(comment *issues_model.Comment, row *slithub_reviewcomment_model.ReviewComment) bool {
	if comment.Type != issues_model.CommentTypeCode || comment.Line <= 0 ||
		comment.Review == nil || comment.Review.Type == issues_model.ReviewTypePending ||
		row == nil || row.AnchorSHA == "" || row.RootID != 0 {
		return false
	}
	_, ok := Parse(comment.Content)
	return ok
}

// sliceLines cuts lines start to end (from 1) out of content; a final LF starts no further line.
func sliceLines(content []byte, start, end int64) (before, lines, after []byte, ok bool) {
	if start < 1 || end < start {
		return nil, nil, nil, false
	}
	from, offset := -1, 0
	for n := int64(1); offset < len(content); n++ {
		next := len(content)
		if i := bytes.IndexByte(content[offset:], '\n'); i >= 0 {
			next = offset + i + 1
		}
		if n == start {
			from = offset
		}
		if n == end {
			return content[:from], content[from:next], content[next:], true
		}
		offset = next
	}
	return nil, nil, nil, false
}

// replace puts repl in place of lines start to end, keeping the line ending and the final newline.
func replace(content []byte, start, end int64, repl []string) ([]byte, bool) {
	before, lines, after, ok := sliceLines(content, start, end)
	if !ok {
		return nil, false
	}
	eol := "\n"
	if i := bytes.IndexByte(content, '\n'); i > 0 && content[i-1] == '\r' {
		eol = "\r\n"
	}
	if i := bytes.IndexByte(lines, '\n'); i >= 0 {
		eol = "\n"
		if i > 0 && lines[i-1] == '\r' {
			eol = "\r\n"
		}
	}
	text := strings.Join(repl, eol)
	switch {
	case bytes.HasSuffix(lines, []byte("\n")):
		if len(repl) > 0 {
			text += eol
		}
	case len(repl) == 0: // the last lines of a file without a final newline go: none appears
		before = bytes.TrimSuffix(bytes.TrimSuffix(before, []byte("\n")), []byte("\r"))
	}
	return bytes.Join([][]byte{before, []byte(text), after}, nil), true
}
