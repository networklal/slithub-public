// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-MIG-04-008

// SlithubPlaceholderReassignment names one placeholder and its target
type SlithubPlaceholderReassignment struct {
	// ID or login of the placeholder
	Placeholder string `json:"placeholder"`
	// login or public e-mail of the target; empty skips the row
	Target string `json:"target"`
}

// SlithubPlaceholderReassignOption asks to reassign many placeholders
// swagger:model
type SlithubPlaceholderReassignOption struct {
	// required: true
	Reassignments []SlithubPlaceholderReassignment `json:"reassignments" binding:"Required"`
}

// SlithubPlaceholderRowResult is the outcome of one row
type SlithubPlaceholderRowResult struct {
	Placeholder string `json:"placeholder"`
	Target      string `json:"target"`
	// processed, failed or skipped
	Status string `json:"status"`
	Reason string `json:"reason"`
}

// SlithubPlaceholderBulkResult counts the outcomes of a bulk reassignment
type SlithubPlaceholderBulkResult struct {
	Processed int                           `json:"processed"`
	Failed    int                           `json:"failed"`
	Skipped   int                           `json:"skipped"`
	Results   []SlithubPlaceholderRowResult `json:"results"`
}
