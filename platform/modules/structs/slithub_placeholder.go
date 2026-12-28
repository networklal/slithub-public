// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-MIG-04-001

import "time"

// SlithubPlaceholder is a placeholder identity of imported activity
type SlithubPlaceholder struct {
	ID                int64                          `json:"id"`
	Login             string                         `json:"login"`
	SourceUserID      int64                          `json:"source_user_id"`
	SourceUsername    string                         `json:"source_username"`
	SourceDisplayName string                         `json:"source_display_name"`
	SourceHost        string                         `json:"source_host"`
	ImportType        string                         `json:"import_type"`
	CreatedAt         time.Time                      `json:"created_at"`
	Memberships       []SlithubPlaceholderMembership `json:"memberships"`
	// the latest reassignment request, or null
	Reassignment *SlithubReassignment `json:"reassignment"`
}

// SlithubPlaceholderMembership is a membership recorded at import; it grants nothing
type SlithubPlaceholderMembership struct {
	Repository string `json:"repository"`
	Permission string `json:"permission"`
}

// SlithubReassignment is a request to move a placeholder's activity to a user
type SlithubReassignment struct {
	ID        int64     `json:"id"`
	Target    string    `json:"target"`
	State     string    `json:"state"`
	Reported  bool      `json:"reported"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SlithubReassignOption names the user who should take a placeholder's activity
// swagger:model
type SlithubReassignOption struct {
	// required: true
	Target string `json:"target" binding:"Required;MaxSize(255)"`
}
