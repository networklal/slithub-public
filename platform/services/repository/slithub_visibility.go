// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository // slithub: BR-REPO-01-031

import (
	"context"

	repo_model "gitea.dev/models/repo"
)

// SetRepoVisibilityNoAudit is setRepoVisibility for services/slithub/repovisibility, which records its own audit event.
func SetRepoVisibilityNoAudit(ctx context.Context, repo *repo_model.Repository, private bool) error {
	return setRepoVisibility(ctx, repo, private)
}
