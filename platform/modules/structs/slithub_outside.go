// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-04-024

import "time"

// SlithubConvertOutsideOption converts a member to an outside collaborator of the selected repositories
type SlithubConvertOutsideOption struct {
	Repositories []string `json:"repositories"`
	// Permission is read (default), write or admin
	Permission string `json:"permission"`
}

// SlithubConvertMemberOption converts an outside collaborator to a member of the teams
type SlithubConvertMemberOption struct {
	Teams []int64 `json:"teams"`
}

// SlithubOutsideCollaborator is a non-member with collaborations on repositories of the organisation
type SlithubOutsideCollaborator struct {
	User         *User    `json:"user"`
	Repositories []string `json:"repositories"`
}

// SlithubFormerAccess is the stored access of a removed member or collaborator
type SlithubFormerAccess struct {
	User         *User    `json:"user"`
	Kind         string   `json:"kind"`
	Reason       string   `json:"reason"`
	Teams        []string `json:"teams"`
	Repositories []string `json:"repositories"`
	// swagger:strfmt date-time
	Created time.Time `json:"created"`
}
