// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-REPO-03-040

// SlithubDeletedBranches lists the branches the delete-merged call deleted (BR-REPO-03-040)
// swagger:model
type SlithubDeletedBranches struct {
	// Deleted holds the names of the deleted branches, sorted
	Deleted []string `json:"deleted"`
}
