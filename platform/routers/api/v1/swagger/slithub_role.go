// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-04-013

import (
	api "gitea.dev/modules/structs"
)

// SlithubRole
// swagger:response SlithubRole
type swaggerResponseSlithubRole struct {
	// in:body
	Body api.SlithubRole `json:"body"`
}

// SlithubRoleList
// swagger:response SlithubRoleList
type swaggerResponseSlithubRoleList struct {
	// in:body
	Body []api.SlithubRole `json:"body"`
}

// swagger:parameters slithubRoleParameterBodies
type swaggerSlithubRoleParameterBodies struct {
	// in:body
	SlithubCreateRoleOption api.SlithubCreateRoleOption

	// in:body
	SlithubEditRoleOption api.SlithubEditRoleOption

	// in:body
	SlithubDirectoryGroupOption api.SlithubDirectoryGroupOption
}

// SlithubRoleAssignment
// swagger:response SlithubRoleAssignment
type swaggerResponseSlithubRoleAssignment struct {
	// in:body
	Body api.SlithubRoleAssignment `json:"body"`
}

// SlithubRoleAssignmentList
// swagger:response SlithubRoleAssignmentList
type swaggerResponseSlithubRoleAssignmentList struct {
	// in:body
	Body []api.SlithubRoleAssignment `json:"body"`
}
