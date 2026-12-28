// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-REPO-03-011

// SlithubDefaultBranch is the signed-in user's default branch name for new repositories (BR-REPO-03-011).
type SlithubDefaultBranch struct {
	// the user's own value, "" when unset
	Value string `json:"value"`
	// whether the administrator enforces the instance value
	Enforced bool `json:"enforced"`
	// the name a new repository of the user gets
	Effective string `json:"effective"`
}

// SlithubDefaultBranchOption sets or, with an empty value, removes the user's own value.
type SlithubDefaultBranchOption struct {
	Value string `json:"value"`
}
