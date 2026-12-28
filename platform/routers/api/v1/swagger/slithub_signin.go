// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-01-018

import (
	api "gitea.dev/modules/structs"
)

// SlithubTwoFactorRequirement
// swagger:response SlithubTwoFactorRequirement
type swaggerSlithubTwoFactorRequirement struct {
	// in:body
	Body api.SlithubTwoFactorRequirement `json:"body"`
}

// swagger:parameters slithubSigninParameterBodies
type swaggerSlithubSigninParameterBodies struct {
	// in:body
	SlithubReleaseEmailOption api.SlithubReleaseEmailOption
}
