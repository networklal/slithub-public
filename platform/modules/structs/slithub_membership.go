// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ORG-02-012

// SlithubGroupMembership is one membership of a group: a user, the user's role in the holding group and the source (BR-ORG-02-012)
type SlithubGroupMembership struct {
	User *User `json:"user"`
	// owner, maintainer or member
	Role string `json:"role"`
	// direct, inherited, shared or inherited_shared
	Source string `json:"source"`
	// full path of the group that holds the membership
	SourceGroup string `json:"source_group"`
}

// SlithubAddMembershipOption adds a user to a group with a role (BR-ORG-02-012)
type SlithubAddMembershipOption struct {
	// required: true
	Username string `json:"username" binding:"Required"`
	// required: true
	// enum: owner,member
	Role string `json:"role" binding:"Required"`
}
