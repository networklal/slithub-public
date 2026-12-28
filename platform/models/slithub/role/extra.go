// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package role

import (
	"context"

	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
)

// ExtraRolesFunc returns further predefined role keys and custom role IDs user holds on repo through a path this
// package does not know (contract S29 section 2, S32 section 3: the S31 share model registers one from its init).
type ExtraRolesFunc func(ctx context.Context, repo *repo_model.Repository, user *user_model.User) ([]string, []int64, error)

var extraRoles []ExtraRolesFunc

// RegisterExtraRoles adds f to the functions collectRoleKeys calls; call it only from init.
func RegisterExtraRoles(f ExtraRolesFunc) {
	extraRoles = append(extraRoles, f)
}
