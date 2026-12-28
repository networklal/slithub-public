// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-REPO-07-002

import api "gitea.dev/modules/structs"

// SlithubUserLFS
// swagger:response SlithubUserLFS
type swaggerSlithubUserLFS struct {
	// in:body
	Body api.SlithubUserLFS `json:"body"`
}

// swagger:parameters slithubUserLFSParameterBodies
type swaggerSlithubUserLFSParameterBodies struct {
	// in:body
	SlithubUserLFSOption api.SlithubUserLFSOption
}
