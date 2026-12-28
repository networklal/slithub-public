// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-ORG-02-005

import (
	api "gitea.dev/modules/structs"
)

// SlithubInvitation
// swagger:response SlithubInvitation
type swaggerResponseSlithubInvitation struct {
	// in:body
	Body api.SlithubInvitation `json:"body"`
}

// SlithubInvitationList
// swagger:response SlithubInvitationList
type swaggerResponseSlithubInvitationList struct {
	// in:body
	Body []api.SlithubInvitation `json:"body"`
}

// SlithubShare
// swagger:response SlithubShare
type swaggerResponseSlithubShare struct {
	// in:body
	Body api.SlithubShare `json:"body"`
}

// SlithubShareList
// swagger:response SlithubShareList
type swaggerResponseSlithubShareList struct {
	// in:body
	Body []api.SlithubShare `json:"body"`
}

// SlithubSharePolicy
// swagger:response SlithubSharePolicy
type swaggerResponseSlithubSharePolicy struct {
	// in:body
	Body api.SlithubSharePolicy `json:"body"`
}

// swagger:parameters slithubInviteParameterBodies
type swaggerSlithubInviteParameterBodies struct {
	// in:body
	SlithubCreateInvitationOption api.SlithubCreateInvitationOption

	// in:body
	SlithubCreateShareOption api.SlithubCreateShareOption

	// in:body
	SlithubSharePolicy api.SlithubSharePolicy
}
