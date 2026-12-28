// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-01-018

// SlithubReleaseEmailOption names the address an administrator releases from an account (BR-IAM-01-018)
type SlithubReleaseEmailOption struct {
	// required: true
	Email string `json:"email" binding:"Required;Email"`
}

// SlithubTwoFactorRequirement is the effective organization two-factor requirement (BR-IAM-01-025 Rule 4)
type SlithubTwoFactorRequirement struct {
	Required   bool `json:"required"`
	SecureOnly bool `json:"secure_only"`
	// names of the organizations whose own setting requires it, nearest first
	EnforcedBy []string `json:"enforced_by"`
}
