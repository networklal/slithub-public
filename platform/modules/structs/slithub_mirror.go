// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-REPO-03-029

// SlithubMirrorHostKeyOption accepts the detected host key by its fingerprint, or enters a host key (BR-REPO-03-029).
type SlithubMirrorHostKeyOption struct {
	// SHA256 fingerprint of the detected host key
	Fingerprint string `json:"fingerprint"`
	// public host key line, as <type> <base64>
	HostKey string `json:"host_key"`
}
