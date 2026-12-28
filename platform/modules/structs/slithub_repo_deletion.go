// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ORG-03-005

import "time"

// SlithubRepoDeletion is a repository pending deletion (contract S18, BR-ORG-03-005)
type SlithubRepoDeletion struct {
	RepoID   int64  `json:"repo_id"`
	FullName string `json:"full_name"`
	// user ID of the user who deleted it; 0 when that account was deleted
	DeletedBy int64 `json:"deleted_by"`
	// swagger:strfmt date-time
	DeletedAt time.Time `json:"deleted_at"`
	// swagger:strfmt date-time
	DueAt time.Time `json:"due_at"`
}
