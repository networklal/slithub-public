// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Team and organisation role entries (contract S14 section 3).
const (
	KeyOrgBasePermission = "org.base_permission"
	KeyTeamsCreation     = "teams.creation"

	BasePermissionNone   = "none"
	TeamsCreationOwners  = "owners"
	TeamsCreationMembers = "members"
)

func init() {
	register(&Entry{
		Key: KeyOrgBasePermission, Kind: KindValue, Type: TypeString,
		Description: "Access every non-restricted member has on every repository of the organisation; higher direct or team grants win.",
		Default:     func() any { return BasePermissionNone },
		Enum:        []string{BasePermissionNone, "read", "write", "admin"},
		Scopes:      []ScopeKind{ScopeInstance, ScopeOrg},
		Lockable:    true,
	}, &Entry{
		Key: KeyTeamsCreation, Kind: KindValue, Type: TypeString,
		Description: "Who may create teams: owners, or every organisation member.",
		Default:     func() any { return TeamsCreationOwners },
		Enum:        []string{TeamsCreationOwners, TeamsCreationMembers},
		Scopes:      []ScopeKind{ScopeInstance, ScopeOrg},
		Lockable:    true,
	})
}
