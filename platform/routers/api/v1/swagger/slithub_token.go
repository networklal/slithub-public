// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-05-029

import (
	api "gitea.dev/modules/structs"
)

// SlithubServiceAccount
// swagger:response SlithubServiceAccount
type swaggerResponseSlithubServiceAccount struct {
	// in:body
	Body api.SlithubServiceAccount `json:"body"`
}

// SlithubServiceAccountList
// swagger:response SlithubServiceAccountList
type swaggerResponseSlithubServiceAccountList struct {
	// in:body
	Body []api.SlithubServiceAccount `json:"body"`
}

// swagger:parameters slithubTokenParameterBodies
type swaggerSlithubTokenParameterBodies struct {
	// in:body
	SlithubCreateServiceAccountOption api.SlithubCreateServiceAccountOption
	// in:body
	SlithubRenameServiceAccountOption api.SlithubRenameServiceAccountOption
}
