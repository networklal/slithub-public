// slithub: BR-ADMIN-03-011
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-ADMIN-03-011

import (
	api "gitea.dev/modules/structs"
)

// SlithubGitHook
// swagger:response SlithubGitHook
type swaggerResponseSlithubGitHook struct {
	// in:body
	Body api.SlithubGitHook `json:"body"`
}

// SlithubGitHookList
// swagger:response SlithubGitHookList
type swaggerResponseSlithubGitHookList struct {
	// in:body
	Body []api.SlithubGitHook `json:"body"`
}

// SlithubCustomIntegrationList
// swagger:response SlithubCustomIntegrationList
type swaggerResponseSlithubCustomIntegrationList struct {
	// in:body
	Body []api.SlithubCustomIntegration `json:"body"`
}

// swagger:parameters slithubPolicyParameterBodies
type swaggerSlithubPolicyParameterBodies struct {
	// in:body
	SlithubGitHookOption api.SlithubGitHookOption
}
