// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-CR-02-019

// SlithubScanImport is the outcome of an import of scan results
type SlithubScanImport struct {
	CommitSHA string `json:"commit_sha"`
	// findings stored for the commit by this import
	Findings int `json:"findings"`
	// results of the file that were not stored
	Skipped int `json:"skipped"`
}
