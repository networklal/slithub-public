// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gitconflict

import "strings"

// Segment is a run of merged text, or one conflict block.
type Segment struct {
	Text     string `json:"text"`
	Conflict bool   `json:"conflict"`
	Ours     string `json:"ours"`
	Theirs   string `json:"theirs"`
}

// isMarker reports a line of exactly seven c followed by a space, "\r" or the line end.
func isMarker(line string, c string) bool {
	body := strings.TrimRight(line, "\r\n")
	m := strings.Repeat(c, 7)
	return strings.HasPrefix(body, m) && (len(body) == 7 || body[7] == ' ' || body[7] == '\r')
}

// HasMarkerLine reports whether s holds an opening or closing conflict marker line.
func HasMarkerLine(s string) bool {
	for line := range strings.SplitSeq(s, "\n") {
		if isMarker(line, "<") || isMarker(line, ">") {
			return true
		}
	}
	return false
}

// Parse splits a merged file with "merge" style markers. ok is false when the text cannot be split without doubt.
func Parse(content []byte) (segments []Segment, ok bool) {
	const (
		outside = iota
		inOurs
		inTheirs
	)
	state, blocks := outside, 0
	var text, ours, theirs strings.Builder
	for _, line := range strings.SplitAfter(string(content), "\n") {
		separator := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r") == "======="
		switch {
		case strings.HasPrefix(line, "|||||||"):
			return nil, false
		case isMarker(line, "<"):
			if state != outside {
				return nil, false
			}
			if text.Len() > 0 {
				segments = append(segments, Segment{Text: text.String()})
				text.Reset()
			}
			state = inOurs
		case separator && state == inOurs:
			state = inTheirs
		case separator && state == inTheirs:
			return nil, false // a side holds a separator line: the split is ambiguous
		case isMarker(line, ">") && state != outside:
			if state != inTheirs {
				return nil, false
			}
			segments = append(segments, Segment{Conflict: true, Ours: ours.String(), Theirs: theirs.String()})
			ours.Reset()
			theirs.Reset()
			state, blocks = outside, blocks+1
		case state == inOurs:
			ours.WriteString(line)
		case state == inTheirs:
			theirs.WriteString(line)
		default:
			text.WriteString(line)
		}
	}
	if state != outside || blocks == 0 {
		return nil, false
	}
	if text.Len() > 0 {
		segments = append(segments, Segment{Text: text.String()})
	}
	return segments, true
}
