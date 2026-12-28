// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-05-020

import (
	api "gitea.dev/modules/structs"
)

// SlithubDeployToken
// swagger:response SlithubDeployToken
type swaggerResponseSlithubDeployToken struct {
	// in:body
	Body api.SlithubDeployToken `json:"body"`
}

// SlithubDeployTokenList
// swagger:response SlithubDeployTokenList
type swaggerResponseSlithubDeployTokenList struct {
	// in:body
	Body []api.SlithubDeployToken `json:"body"`
}

// swagger:parameters slithubDeployTokenParameterBodies
type swaggerSlithubDeployTokenParameterBodies struct {
	// in:body
	SlithubCreateDeployTokenOption api.SlithubCreateDeployTokenOption
}
