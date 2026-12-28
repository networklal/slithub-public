// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-API-04-009

import (
	api "gitea.dev/modules/structs"
)

// SlithubOAuthScopes
// swagger:response SlithubOAuthScopes
type swaggerResponseSlithubOAuthScopes struct {
	// in:body
	Body api.SlithubOAuthScopes `json:"body"`
}

// swagger:parameters slithubOAuthParameterBodies
type swaggerSlithubOAuthParameterBodies struct {
	// in:body
	SlithubOAuthScopes api.SlithubOAuthScopes
}
