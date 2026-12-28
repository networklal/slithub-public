// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ORG-01-034

import "time"

// SlithubGroupTransfer is a queued, running or finished group transfer job (BR-ORG-01-034)
type SlithubGroupTransfer struct {
	ID       int64  `json:"id"`
	GroupID  int64  `json:"group_id"`
	OldPath  string `json:"old_path"`
	NewPath  string `json:"new_path"`
	NewName  string `json:"new_name"`
	TopLevel bool   `json:"top_level"`
	// queued, running, done, failed or cancelled
	Status  string `json:"status"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
	// login of the requester; empty after the account was erased
	RequestedBy string `json:"requested_by"`
	// swagger:strfmt date-time
	CreatedAt time.Time `json:"created_at"`
	// swagger:strfmt date-time
	UpdatedAt time.Time `json:"updated_at"`
}
