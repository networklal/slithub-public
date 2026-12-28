// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-06-018

import (
	api "gitea.dev/modules/structs"
)

// SlithubAdminMode
// swagger:response SlithubAdminMode
type swaggerResponseSlithubAdminMode struct {
	// in:body
	Body api.SlithubAdminMode `json:"body"`
}

// swagger:parameters slithubAdminModeParameterBodies
type swaggerSlithubAdminModeParameterBodies struct {
	// in:body
	SlithubAdminModeOption api.SlithubAdminModeOption
}
