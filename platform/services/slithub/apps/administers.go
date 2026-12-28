// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package apps

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/role/rolecond"
	user_model "gitea.dev/models/user"

	"xorm.io/builder"
)

// administersAnyRepo reports whether doer administers any repository of org by the permission the install check
// reads (firstNotAdmin, X15-17): the candidates are the repositories of org with an access row of doer at admin or
// more and those a role row of doer reaches; no full scan of the organisation. The install-request rule checks it
// before repository names are resolved, so its refusal names no repository (BR-API-04-005 #7, X13-28).
func administersAnyRepo(ctx context.Context, doer, org *user_model.User) (bool, error) {
	adminAccess := builder.Select("repo_id").From("access").
		Where(builder.Eq{"user_id": doer.ID}.And(builder.Gte{"mode": perm.AccessModeAdmin}))
	var repos []*repo_model.Repository
	if err := db.GetEngine(ctx).Where(builder.Eq{"repository.owner_id": org.ID}.And(builder.Or(
		builder.In("repository.id", adminAccess), rolecond.RoleRepoCond("repository.id", doer.ID)))).
		Find(&repos); err != nil {
		return false, err
	}
	for _, r := range repos {
		p, err := access_model.GetDoerRepoPermission(ctx, r, doer)
		if err != nil {
			return false, err
		}
		if p.IsAdmin() {
			return true, nil
		}
	}
	return false, nil
}
