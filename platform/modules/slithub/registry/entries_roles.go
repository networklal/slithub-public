// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Custom role limits per level (contract S29 section 3, BR-IAM-04-013 Rule 3).
const (
	KeyRolesOrgMax      = "roles.org_max"
	KeyRolesInstanceMax = "roles.instance_max"
	KeyRolesRepoMax     = "roles.repo_max"
)

func init() {
	register(&Entry{
		Key: KeyRolesOrgMax, Unit: "roles", Kind: KindLimit, Type: TypeInt,
		Description: "Most custom roles an organisation may define; reference 20 (BR-IAM-04-013).",
		Default:     func() any { return int64(20) },
		Min:         1, Max: 1000,
		Scopes:   []ScopeKind{ScopeInstance, ScopeOrg},
		Lockable: true, AdminOnly: true,
	}, &Entry{
		Key: KeyRolesInstanceMax, Unit: "roles", Kind: KindLimit, Type: TypeInt,
		Description: "Most custom roles the instance may define; reference 20 (BR-IAM-04-013).",
		Default:     func() any { return int64(20) },
		Min:         1, Max: 1000,
		Scopes:    []ScopeKind{ScopeInstance},
		AdminOnly: true,
	}, &Entry{
		Key: KeyRolesRepoMax, Unit: "roles", Kind: KindLimit, Type: TypeInt,
		Description: "Most custom roles a repository may define; reference 20 (BR-IAM-04-013).",
		Default:     func() any { return int64(20) },
		Min:         1, Max: 1000,
		Scopes:   []ScopeKind{ScopeInstance, ScopeRepo},
		Lockable: true, AdminOnly: true,
	})
}
