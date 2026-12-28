// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"context"

	repo_model "gitea.dev/models/repo"
)

// RepoTransferred drops a transferred repository from the installations whose account it left; services/slithub/apps
// sets it at init (X15-28, D-167). services/repository calls it through OnRepoTransferred inside the transfer
// transaction, so a failure rolls the transfer back.
var RepoTransferred func(ctx context.Context, repo *repo_model.Repository) error

// OnRepoTransferred runs RepoTransferred; nil while it is unset.
func OnRepoTransferred(ctx context.Context, repo *repo_model.Repository) error {
	if RepoTransferred == nil {
		return nil
	}
	return RepoTransferred(ctx, repo)
}
