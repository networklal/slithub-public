// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Approval switches (contract W18-CR04a D6, BR-CR-04-017 and BR-CR-04-020).
const (
	KeyApprovalsPreventAuthor = "approvals.prevent_author"
	KeyApprovalsKeepOnPush    = "approvals.keep_on_push"
	// KeyApprovalsRuleMaxRequired bounds the count of one approval rule (contract W18-CR04b D7, BR-CR-04-008).
	KeyApprovalsRuleMaxRequired = "approvals.rule_max_required"
)

func init() {
	register(&Entry{
		Key: KeyApprovalsPreventAuthor, Kind: KindSwitch, Type: TypeBool,
		Description: "Prevent the author of a change request from approving it.",
		Default:     func() any { return true },
		Scopes:      allScopes, Copied: true, Lockable: true, OwnerLockable: true,
	})
	register(&Entry{
		Key: KeyApprovalsKeepOnPush, Kind: KindSwitch, Type: TypeBool,
		Description: "Keep approvals when new commits that change the diff are pushed to a change request.",
		Default:     func() any { return false },
		Scopes:      allScopes, Copied: true, Lockable: true, OwnerLockable: true,
	})
	register(&Entry{
		Key: KeyApprovalsRuleMaxRequired, Kind: KindLimit, Type: TypeInt, Unit: "approvals",
		Description: "Highest required approval count of one approval rule.",
		Default:     func() any { return int64(100) },
		Min:         0, Max: 100,
		Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	})
}
