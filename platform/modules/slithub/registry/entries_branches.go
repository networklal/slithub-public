// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Stale-branch period (contract W18-REPO03a D3, BR-REPO-03-001 Rule 1 and Rule 5).
const KeyBranchesStaleMonths = "branches.stale_months"

func init() {
	register(&Entry{
		Key: KeyBranchesStaleMonths, Unit: "months", Kind: KindLimit, Type: TypeInt,
		Description: "Branches with no commit in this many months are stale; newer ones are active.",
		Default:     func() any { return int64(3) },
		Min:         1, Max: 120,
		Scopes: []ScopeKind{ScopeInstance},
	})
}
