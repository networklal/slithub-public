// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-05-020

import "time"

// SlithubCreateDeployTokenOption creates a project or group deploy token (BR-IAM-05-020).
// swagger:model
type SlithubCreateDeployTokenOption struct {
	// MaxSize(50) mirrors the deploy_key name and the slithub_deploy_token username widths (A-50)

	// required: true
	Name string `json:"name" binding:"Required;MaxSize(50)"`
	// custom username; empty means any username is accepted
	Username string `json:"username" binding:"MaxSize(50)"`
	// read_repository, write_repository (registry scopes come with S43b)
	// required: true
	Scopes []string `json:"scopes"`
	// swagger:strfmt date-time
	ExpiresAt *time.Time `json:"expires_at"`
}

// SlithubDeployToken is a project or group deploy token; the value is only in the creation answer.
// swagger:model
type SlithubDeployToken struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Username string   `json:"username"`
	Scopes   []string `json:"scopes"`
	// swagger:strfmt date-time
	ExpiresAt *time.Time `json:"expires_at"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
	// the token value, only in the creation answer
	Token string `json:"token,omitempty"`
}
