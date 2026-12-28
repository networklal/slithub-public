// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-04-013

import "time"

// Collaborator permissions beyond read, write and admin: the predefined roles the upstream modes do not express
// (contract S29 section 5, BR-IAM-04-001).
const (
	RepoWritePermissionMinimal         RepoWritePermission = "minimal"
	RepoWritePermissionGuest           RepoWritePermission = "guest"
	RepoWritePermissionPlanner         RepoWritePermission = "planner"
	RepoWritePermissionTriage          RepoWritePermission = "triage"
	RepoWritePermissionSecurityManager RepoWritePermission = "security_manager"
	RepoWritePermissionMaintain        RepoWritePermission = "maintain"
)

// SlithubRole is a predefined role (id 0, scope predefined) or a custom role (BR-IAM-04-001, BR-IAM-04-013)
type SlithubRole struct {
	ID int64 `json:"id"`
	// Key of a predefined role, empty for a custom role
	Key   string `json:"key"`
	Name  string `json:"name"`
	Scope string `json:"scope"`
	// OwnerID is the organisation or repository ID of a custom role, 0 for the instance
	OwnerID     int64    `json:"owner_id"`
	BaseRole    string   `json:"base_role"`
	Permissions []string `json:"permissions"`
	// Units maps code, issues, pulls, releases, wiki, projects, packages and actions to none, read, write or admin
	Units      map[string]string `json:"units"`
	AccessMode string            `json:"access_mode"`
	// swagger:strfmt date-time
	Created *time.Time `json:"created,omitempty"`
	// swagger:strfmt date-time
	Updated *time.Time `json:"updated,omitempty"`
}

// SlithubCreateRoleOption defines a custom role
type SlithubCreateRoleOption struct {
	// required: true
	Name string `json:"name"`
	// required: true
	BaseRole    string   `json:"base_role" binding:"Required"`
	Permissions []string `json:"permissions"`
}

// SlithubEditRoleOption changes a custom role; absent fields stay
type SlithubEditRoleOption struct {
	Name        *string   `json:"name"`
	BaseRole    *string   `json:"base_role"`
	Permissions *[]string `json:"permissions"`
}

// SlithubRoleAssignment is one assignment of a role: a role row of a user, team, invited group or directory group,
// or an upstream collaboration (contract S32 section 5, BR-IAM-04-016)
type SlithubRoleAssignment struct {
	ID         int64  `json:"id"`
	Role       string `json:"role"`
	TargetType string `json:"target_type"`
	TargetID   int64  `json:"target_id"`
	// Target is the organisation name or repository full name, empty when the reader may not see it
	Target        string `json:"target"`
	TargetPrivate bool   `json:"target_private"`
	PrincipalType string `json:"principal_type"`
	PrincipalID   int64  `json:"principal_id"`
	// Principal is the login, team name, group name or source:group
	Principal string `json:"principal"`
	// Source is assignment or collaboration
	Source string `json:"source"`
	// Active is false for a group row without its share
	Active bool `json:"active"`
	// swagger:strfmt date-time
	Created *time.Time `json:"created,omitempty"`
}

// SlithubDirectoryGroupOption maps a directory group of an LDAP or SAML source to a role
type SlithubDirectoryGroupOption struct {
	// required: true
	Source string `json:"source" binding:"Required"`
	// required: true
	Group string `json:"group" binding:"Required;MaxSize(255)"`
}
