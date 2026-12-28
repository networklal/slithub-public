// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"context"

	audit_model "gitea.dev/models/audit"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/services/audit"
)

// Audit actions of runner tokens and runners (C6 section 4, R8). Token values never enter an event.
var (
	ActionRunnerTokenCreate = audit_model.Define("runner_token_create", "Created a runner registration token.")
	ActionRunnerTokenReset  = audit_model.Define("runner_token_reset", "Reset a runner registration token.")
	ActionRunnerRegister    = audit_model.Define("runner_register", "Registered a runner.")
	ActionRunnerUpdate      = audit_model.Define("runner_update", "Updated a runner.")
	ActionRunnerDelete      = audit_model.Define("runner_delete", "Deleted a runner.")
	ActionRunnerCreate      = audit_model.Define("runner_create", "Created a runner with an authentication token.")
	ActionRunnerTokenRotate = audit_model.Define("runner_token_rotate", "Rotated a runner authentication token.")
	ActionRunnerTokenRevoke = audit_model.Define("runner_token_revoke", "Revoked a runner authentication token.")
)

// auditScope is the scope of a token or runner: its repository, its owner, or the system.
func auditScope(ctx context.Context, ownerID, repoID int64) audit_model.EntityRef {
	if repoID != 0 {
		if repo, err := repo_model.GetRepositoryByID(ctx, repoID); err == nil {
			return audit.ScopeFromRepository(repo)
		}
		return audit_model.EntityRef{Type: audit_model.ScopeRepository, ID: repoID}
	}
	if ownerID != 0 {
		return audit.ScopeFromUserID(ctx, ownerID)
	}
	return audit.ScopeSystem()
}
