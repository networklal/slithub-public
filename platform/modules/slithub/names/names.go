// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package names holds the slithub name syntax rules that upstream name checks call through tagged hooks (contract S7).
package names

import (
	"regexp"
	"strings"
)

var consecutiveSpecial = regexp.MustCompile(`[-._]{2,}`)

// ReservedPattern returns the refused pattern a user, organisation or group name matches, "" when none.
// "<r>.*" when strings.ToLower(name) starts with r+"." for an r in reserved (BR-ORG-01-026); "*.git" when it ends in ".git" (BR-ORG-01-027).
func ReservedPattern(name string, reserved []string) string {
	lower := strings.ToLower(name)
	for _, r := range reserved {
		if strings.HasPrefix(lower, r+".") {
			return r + ".*"
		}
	}
	if strings.HasSuffix(lower, ".git") {
		return "*.git"
	}
	return ""
}

// HasConsecutiveSpecial reports two or more of '-', '.', '_' in a row (`[-._]{2,}`, BR-ORG-01-027).
func HasConsecutiveSpecial(name string) bool {
	return consecutiveSpecial.MatchString(name)
}
