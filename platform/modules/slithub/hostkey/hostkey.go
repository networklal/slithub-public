// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package hostkey holds the host keys the built-in SSH server offers, so that a rotation reaches new
// connections without a restart (BR-ADMIN-08-005, contract S6 D10, D11). It imports only stdlib and x/crypto/ssh
// because modules/ssh imports it.
package hostkey

import (
	"sync/atomic"

	gossh "golang.org/x/crypto/ssh"
)

type set struct {
	files   []string
	signers []gossh.Signer
}

var current atomic.Pointer[set]

// Store replaces the offered key set; files are the configured host key files (a file that failed to load
// is listed but has no signer, and a rotation leaves it alone).
func Store(files []string, signers []gossh.Signer) {
	current.Store(&set{files: append([]string(nil), files...), signers: append([]gossh.Signer(nil), signers...)})
}

// Signers is the stored set, or fallback before Store.
func Signers(fallback []gossh.Signer) []gossh.Signer {
	if s := current.Load(); s != nil {
		return s.signers
	}
	return fallback
}

// Files are the host key files of the stored set.
func Files() []string {
	if s := current.Load(); s != nil {
		return s.files
	}
	return nil
}

// Running reports whether the built-in SSH server stored its keys.
func Running() bool { return current.Load() != nil }
