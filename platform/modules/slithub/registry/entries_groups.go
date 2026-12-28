// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Group entries (contract S11 section 3, contract S44 section 3).
const (
	KeyGroupsDeletionRetentionDays = "groups.deletion_retention_days"
	KeyGroupsTransferStaleMinutes  = "groups.transfer_stale_minutes"
)

func init() {
	register(&Entry{
		Key: KeyGroupsDeletionRetentionDays, Unit: "days", Kind: KindLimit, Type: TypeInt,
		Description: "Days a deleted group stays read-only and pending deletion before it is removed; 0 removes it at the next run of slithub_purge_due_groups; reference 30 (BR-ORG-01-028).",
		Default:     func() any { return int64(30) },
		Min:         0, Max: 365,
		Scopes:   []ScopeKind{ScopeInstance, ScopeOrg},
		Lockable: true, AdminOnly: true,
	})
	register(&Entry{
		Key: KeyGroupsTransferStaleMinutes, Unit: "minutes", Kind: KindLimit, Type: TypeInt,
		Description: "Minutes after which a group transfer left running counts as failed; an administrator retries it (BR-ORG-01-034)",
		Default:     func() any { return int64(15) },
		Min:         1, Max: 1440,
		Scopes:    []ScopeKind{ScopeInstance},
		AdminOnly: true,
	})
}
