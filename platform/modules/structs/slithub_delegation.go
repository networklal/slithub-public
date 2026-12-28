// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-GOV-02-008

import "time"

// SlithubDelegation is the delegation grant of an organisation service account (contract S40 4.2).
type SlithubDelegation struct {
	Enabled        bool   `json:"enabled"`
	ServiceAccount string `json:"service_account"`
	GrantedBy      string `json:"granted_by"`
	// swagger:strfmt date-time
	Created *time.Time `json:"created,omitempty"`
}

// SlithubDelegationOption grants or revokes the delegation of a service account.
type SlithubDelegationOption struct {
	Enabled bool `json:"enabled"`
}

// SlithubDelegationConsent is a member's consent for the service accounts of an organisation.
type SlithubDelegationConsent struct {
	Org string `json:"org"`
	// swagger:strfmt date-time
	Created time.Time `json:"created"`
}
