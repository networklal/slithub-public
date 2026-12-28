// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-04-026

import (
	api "gitea.dev/modules/structs"
)

// SlithubUserClass
// swagger:response SlithubUserClass
type swaggerSlithubUserClass struct {
	// in:body
	Body api.SlithubUserClass `json:"body"`
}

// swagger:parameters slithubUserClassParameterBodies
type swaggerSlithubUserClassParameterBodies struct {
	// in:body
	SlithubSetUserClassOption api.SlithubSetUserClassOption
}
