// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-06-013

import (
	api "gitea.dev/modules/structs"
)

// SlithubErasure
// swagger:response SlithubErasure
type swaggerResponseSlithubErasure struct {
	// in:body
	Body api.SlithubErasure `json:"body"`
}

// SlithubErasureList
// swagger:response SlithubErasureList
type swaggerResponseSlithubErasureList struct {
	// in:body
	Body []api.SlithubErasure `json:"body"`
}

// swagger:parameters slithubErasureParameterBodies
type swaggerSlithubErasureParameterBodies struct {
	// in:body
	SlithubCreateErasureOption api.SlithubCreateErasureOption
}
