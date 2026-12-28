// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-04-024

import (
	api "gitea.dev/modules/structs"
)

// SlithubOutsideCollaboratorList
// swagger:response SlithubOutsideCollaboratorList
type swaggerResponseSlithubOutsideCollaboratorList struct {
	// in:body
	Body []api.SlithubOutsideCollaborator `json:"body"`
}

// SlithubFormerAccessList
// swagger:response SlithubFormerAccessList
type swaggerResponseSlithubFormerAccessList struct {
	// in:body
	Body []api.SlithubFormerAccess `json:"body"`
}

// swagger:parameters slithubOutsideParameterBodies
type swaggerSlithubOutsideParameterBodies struct {
	// in:body
	SlithubConvertOutsideOption api.SlithubConvertOutsideOption

	// in:body
	SlithubConvertMemberOption api.SlithubConvertMemberOption
}
