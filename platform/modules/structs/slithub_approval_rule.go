// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-CR-04-008

import "time"

// SlithubApprovalRule is one approval rule of a repository (BR-CR-04-008).
type SlithubApprovalRule struct {
	ID                int64    `json:"id"`
	Name              string   `json:"name"`
	RequiredApprovals int      `json:"required_approvals"`
	Branches          []string `json:"branches"`
	Users             []string `json:"users"`
	Teams             []string `json:"teams"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
	// swagger:strfmt date-time
	Updated time.Time `json:"updated_at"`
}

// SlithubCreateApprovalRuleOption creates an approval rule.
type SlithubCreateApprovalRuleOption struct {
	Name              string   `json:"name"`
	RequiredApprovals *int     `json:"required_approvals"`
	Branches          []string `json:"branches"`
	Users             []string `json:"users"`
	Teams             []string `json:"teams"`
}

// SlithubEditApprovalRuleOption changes an approval rule; an absent field stays.
type SlithubEditApprovalRuleOption struct {
	Name              *string   `json:"name"`
	RequiredApprovals *int      `json:"required_approvals"`
	Branches          *[]string `json:"branches"`
	Users             *[]string `json:"users"`
	Teams             *[]string `json:"teams"`
}
