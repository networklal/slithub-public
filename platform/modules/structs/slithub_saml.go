// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-03-003

// SlithubSamlIdentity is the link of a user to a SAML source (BR-IAM-03-003)
type SlithubSamlIdentity struct {
	SourceID int64  `json:"source_id"`
	Source   string `json:"source"`
	NameID   string `json:"name_id"`
	// true when the account was created by this source and its attributes follow the assertion
	Managed bool `json:"managed"`
}

// SlithubEditSamlIdentityOption changes the NameID of a SAML link (BR-IAM-03-003)
type SlithubEditSamlIdentityOption struct {
	// required: true
	NameID string `json:"name_id" binding:"Required;MaxSize(255)"`
}
