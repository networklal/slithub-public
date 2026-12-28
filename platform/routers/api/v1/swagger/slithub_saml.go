// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-03-003

import (
	api "gitea.dev/modules/structs"
)

// SlithubSamlIdentity
// swagger:response SlithubSamlIdentity
type swaggerResponseSlithubSamlIdentity struct {
	// in:body
	Body api.SlithubSamlIdentity `json:"body"`
}

// SlithubSamlIdentityList
// swagger:response SlithubSamlIdentityList
type swaggerResponseSlithubSamlIdentityList struct {
	// in:body
	Body []api.SlithubSamlIdentity `json:"body"`
}

// swagger:parameters slithubSamlParameterBodies
type swaggerSlithubSamlParameterBodies struct {
	// in:body
	SlithubEditSamlIdentityOption api.SlithubEditSamlIdentityOption
}
