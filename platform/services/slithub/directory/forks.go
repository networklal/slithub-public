// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package directory

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
	"gitea.dev/services/slithub/repopolicy"
)

// RemoveLostForks deletes each private fork u owns of a private repository of org that u can no longer read,
// after group sync removed u from a team (contract S17 D6). Errors are logged and the loop goes on.
func RemoveLostForks(ctx context.Context, u *user_model.User, org *organization.Organization) {
	ids, err := repo_model.GetOrgRepositoryIDs(ctx, org.ID)
	if err != nil {
		log.Error("directory: list repositories of org %d: %v", org.ID, err)
		return
	}
	actor := user_model.NewAuthSourceUser()
	for _, id := range ids {
		base, err := repo_model.GetRepositoryByID(ctx, id)
		if err != nil {
			log.Error("directory: load repository %d: %v", id, err)
			continue
		}
		if !base.IsPrivate {
			continue
		}
		fork, err := repo_model.GetUserFork(ctx, id, u.ID)
		if err != nil {
			log.Error("directory: fork of repository %d: %v", id, err)
			continue
		}
		if fork == nil || !fork.IsPrivate {
			continue
		}
		// The two-factor requirement blocks access only until u enrols; that alone must not destroy a fork.
		perm, err := access_model.GetIndividualUserRepoPermission(slithub_signin_model.WithoutTwoFactorBlock(ctx), base, u)
		if err != nil {
			log.Error("directory: permission on repository %d: %v", id, err)
			continue
		}
		if perm.CanRead(unit.TypeCode) {
			continue
		}
		if err := fork.LoadOwner(ctx); err != nil {
			log.Error("directory: load owner of fork %d: %v", fork.ID, err)
			continue
		}
		forkName, baseName := fork.FullName(), base.FullName()
		if err := repo_service.DeleteRepository(repopolicy.WithPurge(ctx), actor, fork, true); err != nil {
			log.Error("directory: delete fork %d of repository %d: %v", fork.ID, id, err)
			continue
		}
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			return slithub_audit.RecordTx(ctx, actor, ActionForkRemove, audit.ScopeFromUser(u), nil, map[string]any{"fork": forkName, "base": baseName})
		}); err != nil {
			log.Error("directory: record fork_remove for fork %d: %v", fork.ID, err)
		}
	}
}
