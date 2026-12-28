// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package placeholder

import (
	"strconv"
	"strings"
)

const (
	loginCut   = 20  // characters of the source username kept in a placeholder login (D1)
	loginTries = 999 // highest collision suffix (D1, A-50)
)

func isSeparator(r byte) bool { return r == '.' || r == '_' || r == '-' }

// baseLogin is the source username made into a valid login stem (D1).
func baseLogin(name string) string {
	var b []byte
	for _, r := range []byte(name) {
		letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !letter && !isSeparator(r) {
			continue
		}
		if isSeparator(r) && len(b) > 0 && isSeparator(b[len(b)-1]) {
			continue
		}
		b = append(b, r)
	}
	s := strings.Trim(string(b), "._-")
	if len(s) > loginCut {
		s = strings.TrimRight(s[:loginCut], "._-")
	}
	if s == "" {
		return "user"
	}
	return s
}

// login is the n-th candidate, starting at 1.
func login(stem string, n int) string {
	if n <= 1 {
		return stem + "-placeholder"
	}
	return stem + "-placeholder-" + strconv.Itoa(n)
}
