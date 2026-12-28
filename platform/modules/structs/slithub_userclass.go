// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-04-026

// SlithubUserClass is the class of a user: internal, external or auditor (contract S27).
type SlithubUserClass struct {
	Username string `json:"username"`
	// internal, external or auditor
	Class string `json:"class"`
	// true when the external class comes from a listed sign-in source (userclass.external_sources)
	ExternalBySource bool `json:"external_by_source"`
}

// SlithubSetUserClassOption sets the class of a user.
type SlithubSetUserClassOption struct {
	// internal, external or auditor
	// required: true
	Class string `json:"class" binding:"Required"`
}
