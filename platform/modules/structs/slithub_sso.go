// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-03-007

import "time"

// SlithubSSOEnforcement is the SSO enforcement state of the instance or an organisation (BR-IAM-03-007)
type SlithubSSOEnforcement struct {
	Enforced bool `json:"enforced"`
	// swagger:strfmt date-time
	EnforcedAt *time.Time `json:"enforced_at,omitempty"`
}

// SlithubSSOEnforcementOption turns SSO enforcement on or off (BR-IAM-03-007)
type SlithubSSOEnforcementOption struct {
	// required: true
	Enforced *bool `json:"enforced"` // the handler refuses nil: binding Required refuses false (X13 4.6)
}

// SlithubSSOAuthorization is a credential authorized for SSO access to an organisation (BR-IAM-03-008)
type SlithubSSOAuthorization struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	CredentialID int64  `json:"credential_id"`
	// swagger:strfmt date-time
	CreatedAt time.Time `json:"created_at"`
}

// SlithubSSOAuthorizationOption authorizes one of the doer's credentials (BR-IAM-03-008)
type SlithubSSOAuthorizationOption struct {
	// required: true
	// enum: token,ssh_key
	Kind string `json:"kind" binding:"Required;In(token,ssh_key)"`
	// required: true
	CredentialID int64 `json:"credential_id" binding:"Required"`
}
