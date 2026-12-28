// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package sigblock finds the signature block Git writes for X.509 signed tags (contract W18-REPO03a D11,
// BR-REPO-03-041 Rule 2). It imports only the standard library so modules/git can use it.
package sigblock

import "bytes"

const (
	x509Begin = "-----BEGIN SIGNED MESSAGE-----"
	x509End   = "\n-----END SIGNED MESSAGE-----"
)

// IsX509Begin reports whether line opens an X.509 signed-message block.
func IsX509Begin(line []byte) bool { return string(line) == x509Begin }

// LastX509 is the position of the last X.509 end line in data, -1 without one: a later begin line never closes.
func LastX509(data []byte) int { return bytes.LastIndex(data, []byte(x509End)) }

// X509 reports whether line, which starts at data[pos], opens an X.509 signed-message block that closes later in
// data. start is pos; end is exclusive, just after the last dash of the end line (no newline).
func X509(data []byte, pos int, line []byte) (start, end int, ok bool) {
	if pos < 0 || pos > len(data) || string(line) != x509Begin {
		return 0, 0, false
	}
	i := bytes.Index(data[pos:], []byte(x509End))
	if i < 0 {
		return 0, 0, false
	}
	return pos, pos + i + len(x509End), true
}
