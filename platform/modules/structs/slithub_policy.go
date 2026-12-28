// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ADMIN-03-011

import "time"

// SlithubGitHook is a global Git hook run by the server for every repository push
type SlithubGitHook struct {
	// pre-receive, update or post-receive
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	// enforce, testing or disabled
	Mode string `json:"mode"`
	// user name of the last writer
	UpdatedBy string `json:"updated_by"`
	// swagger:strfmt date-time
	UpdatedAt time.Time `json:"updated_at"`
}

// SlithubGitHookOption creates or replaces a global Git hook
type SlithubGitHookOption struct {
	Content string `json:"content"`
	// enforce, testing or disabled
	Mode string `json:"mode"`
}

// SlithubCustomIntegration is a repository whose integrations differ from the default webhooks
type SlithubCustomIntegration struct {
	RepoID   int64    `json:"repo_id"`
	FullName string   `json:"full_name"`
	Types    []string `json:"types"`
}
