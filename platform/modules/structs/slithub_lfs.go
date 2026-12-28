// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-REPO-07-002

// SlithubUserLFS is the Git LFS switch of a user (BR-REPO-07-002).
type SlithubUserLFS struct {
	Enabled bool `json:"enabled"`
}

// SlithubUserLFSOption sets the Git LFS switch of a user.
type SlithubUserLFSOption struct {
	// required: true
	Enabled *bool `json:"enabled"` // checked by the handler: binding "Required" refuses false
}
