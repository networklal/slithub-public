// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule

import (
	"context"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/log"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// Audit actions of branch rules (BR-REPO-05-013, -016).
var (
	ActionBranchRuleActorSet = audit_model.Define("branch_rule_actor_set", "Changed the role, group and app lists of branch rule {rule}.")
	ActionBranchRuleBypass   = audit_model.Define("branch_rule_bypass", "Bypassed branch rule {rule} on {ref}.")
)

// RecordBypass writes the event of a bypass; mode is "push" or "merge".
func RecordBypass(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, rule *git_model.ProtectedBranch, ref git.RefName, mode string) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTxWith(ctx, doer, ActionBranchRuleBypass, audit.ScopeFromRepository(repo), nil,
			map[string]any{"rule": rule.RuleName, "ref": string(ref), "mode": mode},
			map[string]any{"rule": rule.RuleName, "ref": string(ref)})
	})
}

// RecordMergeBypass is RecordBypass of a forced merge. The merge is already allowed, so a failure only logs (D8).
func RecordMergeBypass(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, rule *git_model.ProtectedBranch, ref git.RefName) {
	if err := RecordBypass(ctx, doer, repo, rule, ref, "merge"); err != nil {
		log.Error("branch rules: record the bypass of rule %d on %s of repository %d: %v", rule.ID, ref, repo.ID, err)
	}
}
