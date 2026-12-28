// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package issuebranch creates a branch and a linked change request from an issue (BR-CR-01-003, W18-CR01a).
package issuebranch

import (
	"context"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
)

// CanStart is true for a user who may create a branch and a change request in repo from an issue (D1, LR-1).
// An empty repository is allowed: the flow seeds its default branch.
func CanStart(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) bool {
	if doer == nil || !repo.CanContentChange() || !repo.UnitEnabled(ctx, unit.TypePullRequests) {
		return false
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer)
	if err != nil {
		log.Warn("issue branch: permission of user %d in repository %d: %v", doer.ID, repo.ID, err)
		return false
	}
	return perm.CanWrite(unit.TypeCode) && perm.CanRead(unit.TypeIssues) && perm.CanRead(unit.TypePullRequests)
}
