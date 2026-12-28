// slithub: BR-REPO-01-029
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-REPO-01-029

import (
	api "gitea.dev/modules/structs"
)

// SlithubRepoVisibility
// swagger:response SlithubRepoVisibility
type swaggerResponseSlithubRepoVisibility struct {
	// in:body
	Body api.SlithubRepoVisibility `json:"body"`
}

// swagger:parameters slithubRepoVisibilityParameterBodies
type swaggerSlithubRepoVisibilityParameterBodies struct {
	// in:body
	SlithubRepoVisibilityOption api.SlithubRepoVisibilityOption
}
