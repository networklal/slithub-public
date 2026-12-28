// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-REPO-03-011

import (
	api "gitea.dev/modules/structs"
)

// SlithubDefaultBranch
// swagger:response SlithubDefaultBranch
type swaggerSlithubDefaultBranch struct {
	// in:body
	Body api.SlithubDefaultBranch `json:"body"`
}

// swagger:parameters slithubDefaultBranchParameterBodies
type swaggerSlithubDefaultBranchParameterBodies struct {
	// in:body
	SlithubDefaultBranchOption api.SlithubDefaultBranchOption
}
