// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Repository policy entries (contract S18 section 3, BR-ORG-03-004, BR-ORG-03-005).
const (
	KeyReposVisibilityChange      = "repos.visibility_change"
	KeyReposDeleteTransfer        = "repos.delete_transfer"
	KeyReposDeletionRetentionDays = "repos.deletion_retention_days"
	KeyReposTransferConfirmHours  = "repos.transfer_confirm_hours"

	ReposOwners           = "owners"
	ReposOwnersRepoAdmins = "owners_repo_admins"
	ReposRepoAdmins       = "repo_admins"
)

func init() {
	scopes := []ScopeKind{ScopeInstance, ScopeOrg}
	register(
		&Entry{
			Key: KeyReposVisibilityChange, Kind: KindValue, Type: TypeString,
			Description: "Who may change the visibility of existing repositories of an organisation or group: owners, or owners and repository admins (BR-ORG-03-004).",
			Default:     func() any { return ReposOwnersRepoAdmins },
			Enum:        []string{ReposOwners, ReposOwnersRepoAdmins},
			Scopes:      scopes, Lockable: true,
		},
		&Entry{
			Key: KeyReposDeleteTransfer, Kind: KindValue, Type: TypeString,
			Description: "Who may delete or transfer repositories of an organisation or group: owners and administrators, or repository admins as well; owners is required to delete a group that still holds repositories (BR-ORG-03-005).",
			Default:     func() any { return ReposOwners },
			Enum:        []string{ReposOwners, ReposRepoAdmins},
			Scopes:      scopes, Lockable: true,
		},
		&Entry{
			Key: KeyReposDeletionRetentionDays, Unit: "days", Kind: KindLimit, Type: TypeInt,
			Description: "Days a deleted repository stays hidden and restorable before slithub_purge_due_repos purges it; reference 30 (BR-ORG-03-005).",
			Default:     func() any { return int64(30) },
			Min:         1, Max: 90,
			Scopes:   scopes,
			Lockable: true, AdminOnly: true,
		},
		&Entry{
			Key: KeyReposTransferConfirmHours, Unit: "hours", Kind: KindLimit, Type: TypeInt,
			Description: "Hours a pending repository transfer waits for the recipient before it lapses; reference 24 (BR-REPO-01-020).",
			Default:     func() any { return int64(24) },
			Min:         1, Max: 168,
			Scopes:    []ScopeKind{ScopeInstance},
			AdminOnly: true,
		},
	)
}
