// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-REPO-01-029

// SlithubRepoVisibility is the visibility of a repository (BR-REPO-01-029).
// swagger:model
type SlithubRepoVisibility struct {
	// effective level: private, internal or public
	Visibility string `json:"visibility"`
	// the most open level the owner allows
	Ceiling string `json:"ceiling"`
}

// SlithubRepoVisibilityOption sets the visibility of a repository.
// swagger:model
type SlithubRepoVisibilityOption struct {
	// private, internal or public
	// required: true
	Visibility string `json:"visibility"`
}
