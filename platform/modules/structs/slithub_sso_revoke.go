// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-06-029

import "time"

// SlithubSSORevokeOption revokes the SSO authorizations of one user's or all users' credentials (BR-IAM-06-029)
type SlithubSSORevokeOption struct {
	// name of one user; empty with all_users
	User string `json:"user" binding:"MaxSize(255)"`
	// every user of the instance, or every member of the organisation; needs an empty user
	AllUsers bool `json:"all_users"`
	// required: true
	// enum: all,token,ssh_key
	Kind string `json:"kind" binding:"Required;In(all,token,ssh_key)"`
}

// SlithubSSORevokeResult counts the credentials revoked by one action (BR-IAM-06-029)
type SlithubSSORevokeResult struct {
	Tokens  int64 `json:"tokens"`
	SSHKeys int64 `json:"ssh_keys"`
	Users   int64 `json:"users"`
}

// SlithubSSORevocation is a credential whose SSO authorizations were revoked; the credential is kept (BR-IAM-06-029)
type SlithubSSORevocation struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	CredentialID int64  `json:"credential_id"`
	// token name or key title, empty when the credential was deleted later
	CredentialName string `json:"credential_name"`
	User           string `json:"user"`
	// "instance" or the organisation name
	Unit      string `json:"unit"`
	RevokedBy string `json:"revoked_by"`
	// swagger:strfmt date-time
	RevokedAt time.Time `json:"revoked_at"`
}
