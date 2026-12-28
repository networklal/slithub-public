// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-06-018

// SlithubAdminMode is the administrator mode of the authenticated administrator
type SlithubAdminMode struct {
	Enabled bool `json:"enabled"`
}

// SlithubAdminModeOption turns the administrator mode on or off
type SlithubAdminModeOption struct {
	// required: true
	Enabled *bool `json:"enabled"`
}
