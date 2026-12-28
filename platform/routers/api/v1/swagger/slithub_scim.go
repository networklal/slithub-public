// slithub: BR-IAM-03-015
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-03-015

import (
	api "gitea.dev/modules/structs"
)

// SlithubSCIMUser
// swagger:response SlithubSCIMUser
type swaggerResponseSlithubSCIMUser struct {
	// in:body
	Body api.SlithubSCIMUser `json:"body"`
}

// SlithubSCIMGroup
// swagger:response SlithubSCIMGroup
type swaggerResponseSlithubSCIMGroup struct {
	// in:body
	Body api.SlithubSCIMGroup `json:"body"`
}

// SlithubSCIMListResponse
// swagger:response SlithubSCIMListResponse
type swaggerResponseSlithubSCIMListResponse struct {
	// in:body
	Body api.SlithubSCIMListResponse `json:"body"`
}

// SlithubSCIMError
// swagger:response SlithubSCIMError
type swaggerResponseSlithubSCIMError struct {
	// in:body
	Body api.SlithubSCIMError `json:"body"`
}

// SlithubSCIMServiceProviderConfig
// swagger:response SlithubSCIMServiceProviderConfig
type swaggerResponseSlithubSCIMServiceProviderConfig struct {
	// in:body
	Body api.SlithubSCIMServiceProviderConfig `json:"body"`
}

// swagger:parameters slithubSCIMParameterBodies
type swaggerSlithubSCIMParameterBodies struct {
	// in:body
	SlithubSCIMUser api.SlithubSCIMUser
	// in:body
	SlithubSCIMGroup api.SlithubSCIMGroup
	// in:body
	SlithubSCIMPatchRequest api.SlithubSCIMPatchRequest
}
