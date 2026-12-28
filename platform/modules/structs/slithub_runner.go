// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: NFR-017

import "time"

// SlithubStopReason names the limit that stopped a job (BR-PLANS-06-010)
type SlithubStopReason struct {
	// registry key or app.ini key of the limit, e.g. "actions.job_timeout_minutes"
	Rule string `json:"rule"`
	// swagger:strfmt date-time
	StoppedAt time.Time `json:"stopped_at"`
}

// CreateSlithubRunnerOption creates a runner with its own authentication token (BR-IAM-05-016)
type CreateSlithubRunnerOption struct {
	// required: true
	Name        string   `json:"name" binding:"Required;MaxSize(255)"`
	Description string   `json:"description"`
	Labels      []string `json:"labels"`
	// defaults to true; false needs actions.allow_persistent_runners
	Ephemeral *bool `json:"ephemeral"`
}

// SlithubRunnerToken is a runner with its authentication token, returned once (BR-IAM-05-016)
// swagger:model
type SlithubRunnerToken struct {
	ID   int64  `json:"id"`
	UUID string `json:"uuid"`
	Name string `json:"name"`
	// the runner authentication token (prefix slrt_), shown only in this response
	Token     string `json:"token"`
	Ephemeral bool   `json:"ephemeral"`
	OwnerID   int64  `json:"owner_id"`
	RepoID    int64  `json:"repo_id"`
}
