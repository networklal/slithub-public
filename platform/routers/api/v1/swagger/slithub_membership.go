// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-ORG-02-012

import (
	api "gitea.dev/modules/structs"
)

// SlithubGroupMembership
// swagger:response SlithubGroupMembership
type swaggerResponseSlithubGroupMembership struct {
	// in:body
	Body api.SlithubGroupMembership `json:"body"`
}

// SlithubGroupMembershipList
// swagger:response SlithubGroupMembershipList
type swaggerResponseSlithubGroupMembershipList struct {
	// in:body
	Body []api.SlithubGroupMembership `json:"body"`
}

// swagger:parameters slithubMembershipParameterBodies
type swaggerSlithubMembershipParameterBodies struct {
	// in:body
	SlithubAddMembershipOption api.SlithubAddMembershipOption
}
