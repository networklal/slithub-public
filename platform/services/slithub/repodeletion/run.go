// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repodeletion

import (
	"context"
	"errors"
	"fmt"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/slithub/repopolicy"
)

// RunDue purges every repository whose retention period has passed (005 #4); one failure does not stop the others.
func RunDue(ctx context.Context, doer *user_model.User) error {
	if doer == nil {
		doer = user_model.NewGhostUser()
	}
	due, err := slithub_repodeletion_model.Due(ctx, timeutil.TimeStampNow())
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range due {
		repo, err := repo_model.GetRepositoryByID(ctx, d.RepoID)
		if repo_model.IsErrRepoNotExist(err) {
			err = drop(ctx, doer, d, "retention")
		} else if err == nil {
			err = purgeOrRestore(ctx, doer, repo, d)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("repository %d: %w", d.RepoID, err))
		}
	}
	return errors.Join(errs...)
}

// purgeOrRestore purges a due repository, or restores it when the user who deleted it is gone or lost the right to
// delete it (D6, R5).
func purgeOrRestore(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, d *slithub_repodeletion_model.RepoDeletion) error {
	lost, err := deleterLostAccess(ctx, repo, d)
	if err != nil {
		return err
	}
	if lost {
		return restore(ctx, doer, repo, d, "deleter_lost_access")
	}
	return purge(ctx, doer, repo, d, "retention")
}

func deleterLostAccess(ctx context.Context, repo *repo_model.Repository, d *slithub_repodeletion_model.RepoDeletion) (bool, error) {
	if d.DeletedBy == 0 {
		return true, nil
	}
	u, err := user_model.GetUserByID(ctx, d.DeletedBy)
	if user_model.IsErrUserNotExist(err) {
		return true, nil
	} else if err != nil {
		return false, err
	}
	if !u.IsActive || u.ProhibitLogin { // shortcut: account eligibility is these two flags (D6, R5, 027-C15); upgrade when the API gains more
		return true, nil
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, u)
	if err != nil {
		return false, err
	}
	if !access_model.CanDoerManageRepoDangerZone(ctx, u, repo, &perm) {
		return true, nil
	}
	if err := repopolicy.CheckDeleteTransfer(ctx, u, repo, "delete"); errors.Is(err, util.ErrPermissionDenied) {
		return true, nil
	} else if err != nil {
		return false, err
	}
	return false, nil
}
