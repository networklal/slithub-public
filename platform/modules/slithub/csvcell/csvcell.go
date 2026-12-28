// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package csvcell neutralises CSV text cells a spreadsheet would read as a formula (X10-16, one helper for the
// audit and the credential exports).
package csvcell

import "strings"

// Cell prefixes s with ' when its first character is a tab or a carriage return, or when its first character other
// than a space is =, +, - or @; any other s is returned unchanged.
func Cell(s string) string {
	if s == "" {
		return s
	}
	if s[0] == '\t' || s[0] == '\r' {
		return "'" + s
	}
	if t := strings.TrimLeft(s, " "); t != "" && strings.ContainsRune("=+-@", rune(t[0])) {
		return "'" + s
	}
	return s
}
