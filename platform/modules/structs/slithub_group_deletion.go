// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ORG-01-028

import "time"

// SlithubGroupDeletion is the pending deletion of a group (contract S11, BR-ORG-01-028)
type SlithubGroupDeletion struct {
	OrgID int64 `json:"org_id"`
	// internal owner name
	Name     string `json:"name"`
	FullPath string `json:"full_path"`
	// user ID of the owner who deleted it (owners and site administrators only); 0 when that account was deleted
	DeletedBy *int64 `json:"deleted_by,omitempty"`
	// swagger:strfmt date-time
	DeletedAt time.Time `json:"deleted_at"`
	// swagger:strfmt date-time
	DueAt time.Time `json:"due_at"`
}

// SlithubPurgeGroupOption confirms a permanent group deletion with the full group path
type SlithubPurgeGroupOption struct {
	// required: true
	ConfirmPath string `json:"confirm_path" binding:"Required"`
}

// SlithubRecreateGroupOption names the group_purge audit event to recreate an organization from
type SlithubRecreateGroupOption struct {
	// required: true
	EventID int64 `json:"event_id" binding:"Required"`
}
