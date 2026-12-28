// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package rolexpiry holds the system expiry path of a collaborator role row (X13-48). Go lets only packages under
// services/slithub import it, so no router can reach the unchecked removal.
package rolexpiry

import (
	"context"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
)

// ExpireCollaboratorRole is set by services/slithub/role at init: ClearCollaboratorRole without the doer's
// assignment checks, for the expiry task of services/slithub/invite (contract X12a 4.4).
var ExpireCollaboratorRole func(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, u *user_model.User, upstream func(context.Context) error) (isCollab, removed bool, err error)
