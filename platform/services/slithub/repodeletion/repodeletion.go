// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package repodeletion restores, lists and purges pending repository deletions (contract S18 section 4.4,
// BR-ORG-03-005). Only routers and services/cron import it.
package repodeletion

import (
	"context"
	"fmt"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	actions_service "gitea.dev/services/actions"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_credential "gitea.dev/services/slithub/credential"
	"gitea.dev/services/slithub/repopolicy"
)

var (
	ActionRepoRestore = audit_model.Define("repo_restore", "Restored deleted repository {scope}.")
	ActionRepoPurge   = audit_model.Define("repo_purge", "Permanently deleted repository {repo}.")

	ActionRepoDeletionDrop = audit_model.Define("repo_deletion_drop", "Dropped the pending deletion of missing repository {repo_id}.")
)

func notPending(repoID int64) error {
	return util.NewNotExistErrorf("repository: rule not_pending: repository %d is not pending deletion", repoID)
}

// load returns the row and its repository, or 404 rule not_pending.
func load(ctx context.Context, repoID int64) (*slithub_repodeletion_model.RepoDeletion, *repo_model.Repository, error) {
	d, has, err := slithub_repodeletion_model.Get(ctx, repoID)
	if err != nil {
		return nil, nil, err
	}
	if !has {
		return nil, nil, notPending(repoID)
	}
	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	if err != nil {
		return nil, nil, err
	}
	return d, repo, nil
}

// Restore makes a pending repository active again; owners of its owner and site administrators may (005 #3, A-90).
// The check order is load, owner, then the retention window, so a caller who is not an owner learns nothing (D5).
func Restore(ctx context.Context, doer *user_model.User, repoID int64) (*repo_model.Repository, error) {
	d, has, err := slithub_repodeletion_model.Get(ctx, repoID)
	if err != nil {
		return nil, err
	} else if !has {
		return nil, notPending(repoID)
	}
	return RestoreRow(ctx, doer, d)
}

// RestoreRow is Restore bound to the pending-deletion row d the caller checked (H12): owner and expiry are checked on
// d, and the transaction removes exactly d; when the row was replaced since, nothing changes (404 rule not_pending).
func RestoreRow(ctx context.Context, doer *user_model.User, d *slithub_repodeletion_model.RepoDeletion) (*repo_model.Repository, error) {
	repo, err := repo_model.GetRepositoryByID(ctx, d.RepoID)
	if repo_model.IsErrRepoNotExist(err) {
		return nil, notPending(d.RepoID)
	} else if err != nil {
		return nil, err
	}
	if ok, err := repopolicy.IsRepoOwner(ctx, doer, repo); err != nil {
		return nil, err
	} else if !ok {
		return nil, notPending(d.RepoID) // the caller may not know it exists (R6)
	}
	if timeutil.TimeStampNow() >= d.DueUnix {
		return nil, util.NewAlreadyExistErrorf("repository: rule retention_passed: the retention period of %s ended at %s; it can no longer be restored", repo.FullName(), repopolicy.RFC3339(d.DueUnix))
	}
	return repo, restore(ctx, doer, repo, d, "")
}

// restore ends a pending deletion without the window check; trigger is recorded when set.
func restore(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, d *slithub_repodeletion_model.RepoDeletion, trigger string) error {
	after := map[string]any{"state": "active"}
	if trigger != "" {
		after["trigger"] = trigger
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if n, err := slithub_repodeletion_model.DeleteRowCount(ctx, d); err != nil {
			return err
		} else if n != 1 { // H1: a racing restore or purge already took the row
			return notPending(repo.ID)
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRepoRestore, audit.ScopeFromRepository(repo),
			map[string]any{"state": "pending_deletion", "due_at": repopolicy.RFC3339(d.DueUnix)}, after)
	}); err != nil {
		return err
	}
	if repo.UnitEnabled(ctx, unit.TypeActions) {
		if err := actions_service.DetectAndHandleSchedules(ctx, repo); err != nil {
			log.Error("slithub repo restore schedules: %v", err)
		}
	}
	return nil
}

// Delete is the delete of the web and the API: a repository that is not pending becomes pending; a pending one is
// purged at once when the doer is an owner of it and the caller carries purge intent (R3, D4, H2), else refused.
// purgeIntent is true only when the request itself asked for the permanent deletion of a repository it saw pending.
func Delete(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, purgeIntent bool) (purged bool, err error) {
	if doer == nil { // H3
		return false, util.NewPermissionDeniedErrorf("repository: rule danger_zone: no signed-in user may delete %s", repo.FullName())
	}
	d, has, err := slithub_repodeletion_model.Get(ctx, repo.ID)
	if err != nil {
		return false, err
	}
	if !has {
		perm, err := access_model.GetDoerRepoPermission(ctx, repo, doer) // R5: the service checks the danger zone itself
		if err != nil {
			return false, err
		}
		if !access_model.CanDoerManageRepoDangerZone(ctx, doer, repo, &perm) {
			return false, util.NewPermissionDeniedErrorf("repository: rule danger_zone: %s may not delete %s", doer.Name, repo.FullName())
		}
		return false, repo_service.DeleteRepository(ctx, doer, repo, true)
	}
	if ok, err := repopolicy.IsRepoOwner(ctx, doer, repo); err != nil {
		return false, err
	} else if !ok {
		return false, util.NewPermissionDeniedErrorf("repository: rule owner: only owners of %s may delete a pending repository permanently", repo.OwnerName)
	}
	if !purgeIntent { // H2: it became pending after the request was assigned; the first delete must not purge
		return false, util.NewAlreadyExistErrorf("repository: rule pending: %s is pending deletion; confirm the permanent deletion to purge it", repo.FullName())
	}
	fresh, err := repo_model.GetRepositoryByID(ctx, repo.ID) // the request's copy is archived in memory only
	if err != nil {
		return false, err
	}
	return true, purge(ctx, doer, fresh, d, "owner")
}

// PermanentDelete purges a pending repository at once; site administrators only (005 #5).
func PermanentDelete(ctx context.Context, doer *user_model.User, repoID int64) error {
	if doer == nil || !doer.IsAdmin {
		return util.NewPermissionDeniedErrorf("repository: rule admin: only site administrators may delete a repository permanently")
	}
	d, repo, err := load(ctx, repoID)
	if repo_model.IsErrRepoNotExist(err) {
		d, has, err := slithub_repodeletion_model.Get(ctx, repoID)
		if err != nil || !has {
			return err
		}
		return drop(ctx, doer, d, "admin")
	} else if err != nil {
		return err
	}
	return purge(ctx, doer, repo, d, "admin")
}

// purge deletes the repository through upstream, then records repo_purge in its own transaction (A-81).
func purge(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, d *slithub_repodeletion_model.RepoDeletion, trigger string) error {
	snapshot := map[string]any{
		"repo_id": repo.ID, "full_name": repo.FullName(), "deleted_by": d.DeletedBy,
		"deleted_at": repopolicy.RFC3339(d.DeletedUnix), "due_at": repopolicy.RFC3339(d.DueUnix),
	}
	bots, _, err := tokenscope.ListResourceTokens(ctx, tokenscope.KindProject, repo.ID, db.ListOptions{})
	if err != nil {
		return err
	}
	if err := slithub_credential.DropTargetTokens(ctx, doer, bots, trigger); err != nil { // X11-33: before the repository goes
		return err
	}
	if err := repo_service.DeleteRepository(repopolicy.WithPurge(ctx), doer, repo, true); err != nil {
		return fmt.Errorf("delete repository %d: %w", repo.ID, err)
	}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		// the owner's scope: with the row gone, a repository-scoped event matches no group view or stream (X21b)
		return slithub_audit.RecordTxWith(ctx, doer, ActionRepoPurge, audit.ScopeFromUserID(ctx, repo.OwnerID), snapshot,
			map[string]any{"state": "deleted", "trigger": trigger}, map[string]any{"repo": repo.FullName()})
	}); err != nil {
		// the repository is gone: a late record failure is logged, not returned (A-81, X10-20)
		log.Error("slithub repo_purge record of repository %d: %v", repo.ID, err)
	}
	return nil
}

// drop deletes the pending row of a repository that no longer exists and records repo_deletion_drop (X10-20).
func drop(ctx context.Context, doer *user_model.User, d *slithub_repodeletion_model.RepoDeletion, trigger string) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_repodeletion_model.Delete(ctx, d.RepoID); err != nil {
			return err
		}
		return slithub_audit.RecordTxWith(ctx, doer, ActionRepoDeletionDrop, audit.ScopeSystem(),
			map[string]any{"repo_id": d.RepoID, "deleted_by": d.DeletedBy, "due_at": repopolicy.RFC3339(d.DueUnix)},
			map[string]any{"state": "dropped", "trigger": trigger}, map[string]any{"repo_id": d.RepoID})
	})
}

// ListOfOwner lists the pending repositories of an owner (organisation, group or user); a caller who is not an
// owner of it gets 404.
func ListOfOwner(ctx context.Context, doer, owner *user_model.User, opts db.ListOptions) ([]*slithub_repodeletion_model.RepoDeletion, int64, error) {
	if doer == nil {
		return nil, 0, util.ErrNotExist
	}
	ok := doer.ID == owner.ID || doer.IsAdmin
	if owner.IsOrganization() {
		var err error
		if ok, err = organizationOwner(ctx, doer, owner); err != nil {
			return nil, 0, err
		}
	}
	if !ok {
		return nil, 0, util.ErrNotExist
	}
	return slithub_repodeletion_model.List(ctx, []int64{owner.ID}, "", opts)
}

func organizationOwner(ctx context.Context, doer, owner *user_model.User) (bool, error) {
	return repopolicy.IsRepoOwner(ctx, doer, &repo_model.Repository{OwnerID: owner.ID, Owner: owner})
}

// ListAll lists every pending repository; site administrators only.
func ListAll(ctx context.Context, doer *user_model.User, keyword string, opts db.ListOptions) ([]*slithub_repodeletion_model.RepoDeletion, int64, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, 0, util.NewPermissionDeniedErrorf("repository: rule admin: only site administrators may list every deleted repository")
	}
	return slithub_repodeletion_model.List(ctx, nil, keyword, opts)
}

// ToAPI converts a row.
func ToAPI(ctx context.Context, d *slithub_repodeletion_model.RepoDeletion) (*structs.SlithubRepoDeletion, error) {
	repo, err := repo_model.GetRepositoryByID(ctx, d.RepoID)
	if err != nil {
		return nil, err
	}
	return &structs.SlithubRepoDeletion{
		RepoID: d.RepoID, FullName: repo.FullName(), DeletedBy: d.DeletedBy,
		DeletedAt: d.DeletedUnix.AsTime().UTC(), DueAt: d.DueUnix.AsTime().UTC(),
	}, nil
}
