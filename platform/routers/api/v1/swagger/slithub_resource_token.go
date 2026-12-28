// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-05-013

import (
	api "gitea.dev/modules/structs"
)

// SlithubTokenRestriction
// swagger:response SlithubTokenRestriction
type swaggerResponseSlithubTokenRestriction struct {
	// in:body
	Body api.SlithubTokenRestriction `json:"body"`
}

// SlithubResourceToken
// swagger:response SlithubResourceToken
type swaggerResponseSlithubResourceToken struct {
	// in:body
	Body api.SlithubResourceToken `json:"body"`
}

// SlithubResourceTokenList
// swagger:response SlithubResourceTokenList
type swaggerResponseSlithubResourceTokenList struct {
	// in:body
	Body []api.SlithubResourceToken `json:"body"`
}

// swagger:parameters slithubResourceTokenParameterBodies
type swaggerSlithubResourceTokenParameterBodies struct {
	// in:body
	SlithubTokenRestrictionOption api.SlithubTokenRestrictionOption
	// in:body
	SlithubCreateResourceTokenOption api.SlithubCreateResourceTokenOption
}
