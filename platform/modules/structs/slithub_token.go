// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-05-029

import "time"

// SlithubCreateServiceAccountOption creates a service account (BR-IAM-05-029).
// swagger:model
type SlithubCreateServiceAccountOption struct {
	// required: true
	Name string `json:"name" binding:"Required;MaxSize(40)"`
	// instance, org or repo; the organisation route always uses org
	Level string `json:"level"`
	// organisation name, level org
	Org string `json:"org"`
	// repository as owner/name, level repo
	Repo string `json:"repo"`
}

// SlithubRenameServiceAccountOption renames a service account.
// swagger:model
type SlithubRenameServiceAccountOption struct {
	// required: true
	Name string `json:"name" binding:"Required;MaxSize(40)"`
}

// SlithubServiceAccount is a service account: a bot user with a level.
// swagger:model
type SlithubServiceAccount struct {
	ID     int64  `json:"id"`
	Login  string `json:"login"`
	Level  string `json:"level"`
	OrgID  int64  `json:"org_id"`
	RepoID int64  `json:"repo_id"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
}
