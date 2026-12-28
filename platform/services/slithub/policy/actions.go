// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package policy

import (
	policy_model "gitea.dev/models/slithub/policy"
	gitea_context "gitea.dev/services/context"
)

// RefuseTokenOverride refuses a repository override of its owner's job token policy while
// actions.enforce_token_policy holds at the owner scope; true when it flashed and redirected (BR-ADMIN-03-024 #2).
func RefuseTokenOverride(ctx *gitea_context.Context, override bool, redirect string) bool {
	if !override || !policy_model.TokenPolicyEnforced(ctx.Repo.Repository.OwnerID) {
		return false
	}
	ctx.Flash.Error(ctx.Tr("slithub.actions.token_policy_enforced"))
	ctx.Redirect(redirect)
	return true
}
