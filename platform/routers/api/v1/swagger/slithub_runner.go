// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: NFR-017

import (
	api "gitea.dev/modules/structs"
)

// SlithubStopReason
// swagger:response SlithubStopReason
type swaggerSlithubStopReason struct {
	// in:body
	Body api.SlithubStopReason `json:"body"`
}

// SlithubRunnerToken
// swagger:response SlithubRunnerToken
type swaggerSlithubRunnerToken struct {
	// in:body
	Body api.SlithubRunnerToken `json:"body"`
}

// swagger:parameters slithubRunnerParameterBodies
type swaggerSlithubRunnerParameterBodies struct {
	// in:body
	CreateSlithubRunnerOption api.CreateSlithubRunnerOption
}
