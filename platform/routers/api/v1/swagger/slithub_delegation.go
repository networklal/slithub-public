// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-GOV-02-008

import (
	api "gitea.dev/modules/structs"
)

// SlithubDelegation
// swagger:response SlithubDelegation
type swaggerResponseSlithubDelegation struct {
	// in:body
	Body api.SlithubDelegation `json:"body"`
}

// SlithubDelegationConsentList
// swagger:response SlithubDelegationConsentList
type swaggerResponseSlithubDelegationConsentList struct {
	// in:body
	Body []api.SlithubDelegationConsent `json:"body"`
}

// swagger:parameters slithubDelegationParameterBodies
type swaggerSlithubDelegationParameterBodies struct {
	// in:body
	SlithubDelegationOption api.SlithubDelegationOption
}
