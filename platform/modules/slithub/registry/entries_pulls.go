// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Change request template variables (contract W18-CR01b D13, BR-CR-01-007).
const KeyPullsTemplateCommitLimit = "pulls.template_commit_limit"

func init() {
	register(&Entry{
		Key: KeyPullsTemplateCommitLimit, Unit: "commits", Kind: KindLimit, Type: TypeInt,
		Description: "Most recent commits listed by change request template variables.",
		Default:     func() any { return int64(100) },
		Min:         1, Max: 1000,
		Scopes: []ScopeKind{ScopeInstance},
	})
}
