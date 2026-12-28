// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-03-007

import (
	api "gitea.dev/modules/structs"
)

// SlithubSSOEnforcement
// swagger:response SlithubSSOEnforcement
type swaggerResponseSlithubSSOEnforcement struct {
	// in:body
	Body api.SlithubSSOEnforcement `json:"body"`
}

// SlithubSSOAuthorizationList
// swagger:response SlithubSSOAuthorizationList
type swaggerResponseSlithubSSOAuthorizationList struct {
	// in:body
	Body []api.SlithubSSOAuthorization `json:"body"`
}

// swagger:parameters slithubSSOParameterBodies
type swaggerSlithubSSOParameterBodies struct {
	// in:body
	SlithubSSOEnforcementOption api.SlithubSSOEnforcementOption
	// in:body
	SlithubSSOAuthorizationOption api.SlithubSSOAuthorizationOption
	// in:body
	SlithubSSORevokeOption api.SlithubSSORevokeOption // slithub: BR-IAM-06-029
}
