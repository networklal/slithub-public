// slithub: BR-IAM-04-027
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-04-027

import (
	api "gitea.dev/modules/structs"
)

// SlithubTeamParent
// swagger:response SlithubTeamParent
type swaggerResponseSlithubTeamParent struct {
	// in:body
	Body api.SlithubTeamParent `json:"body"`
}

// SlithubTeamAccessChange
// swagger:response SlithubTeamAccessChange
type swaggerResponseSlithubTeamAccessChange struct {
	// in:body
	Body api.SlithubTeamAccessChange `json:"body"`
}

// SlithubAllRepoRole
// swagger:response SlithubAllRepoRole
type swaggerResponseSlithubAllRepoRole struct {
	// in:body
	Body api.SlithubAllRepoRole `json:"body"`
}

// SlithubAllRepoRoleList
// swagger:response SlithubAllRepoRoleList
type swaggerResponseSlithubAllRepoRoleList struct {
	// in:body
	Body []api.SlithubAllRepoRole `json:"body"`
}

// SlithubAccessEntryList
// swagger:response SlithubAccessEntryList
type swaggerResponseSlithubAccessEntryList struct {
	// in:body
	Body []api.SlithubAccessEntry `json:"body"`
}

// swagger:parameters slithubCollabParameterBodies
type swaggerSlithubCollabParameterBodies struct {
	// in:body
	SlithubTeamParentOption api.SlithubTeamParentOption

	// in:body
	SlithubPromoteOwnersOption api.SlithubPromoteOwnersOption

	// in:body
	SlithubAllRepoRoleOption api.SlithubAllRepoRoleOption
}
