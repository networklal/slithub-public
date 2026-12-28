// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ADMIN-08-005

// SlithubSSHHostKey is one host key of the built-in SSH server (BR-ADMIN-08-005)
type SlithubSSHHostKey struct {
	// key type, e.g. "ssh-ed25519"
	Type string `json:"type"`
	// SHA256 fingerprint as ssh-keygen -l prints it
	Fingerprint string `json:"fingerprint"`
}

// SlithubSSHHostKeys is the host key set of the built-in SSH server (BR-ADMIN-08-005)
type SlithubSSHHostKeys struct {
	BuiltinServer bool                 `json:"builtin_server"`
	Keys          []*SlithubSSHHostKey `json:"keys"`
}
