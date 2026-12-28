// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repopolicy

import (
	"context"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	actions_service "gitea.dev/services/actions"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_setting "gitea.dev/services/slithub/setting"
)

var ActionRepoDelete = audit_model.Define("repo_delete", "Deleted repository {scope}: hidden and restorable until the purge.")

const secondsPerDay = 24 * 3600 // unit constant (A-50), not a limit

// RFC3339 formats a timestamp as RFC 3339 UTC.
func RFC3339(ts timeutil.TimeStamp) string { return ts.AsTime().UTC().Format(time.RFC3339) }

// RetentionDays is the effective retention of the deleted repositories of repo's owner, in days.
func RetentionDays(_ context.Context, repo *repo_model.Repository) int64 {
	scope := slithub_setting.ScopeInstance()
	if repo.Owner != nil && repo.Owner.IsOrganization() {
		scope = slithub_setting.ScopeOfOrg(repo.Owner)
	}
	return registry.Int(registry.KeyReposDeletionRetentionDays, scope)
}

// SoftDelete turns a deletion into a pending deletion (005 #3): handled true means upstream must not delete.
func SoftDelete(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) (bool, error) {
	if isPurge(ctx) {
		return false, nil
	}
	if doer == nil {
		return true, util.ErrPermissionDenied
	}
	if pending, err := slithub_repodeletion_model.IsPending(ctx, repo.ID); err != nil {
		return true, err
	} else if pending {
		return true, util.ErrNotExist
	}
	if err := CheckDeleteTransfer(ctx, doer, repo, "delete"); err != nil {
		return true, err
	}
	days := RetentionDays(ctx, repo)
	now := timeutil.TimeStampNow()
	d := &slithub_repodeletion_model.RepoDeletion{RepoID: repo.ID, DeletedBy: doer.ID, DeletedUnix: now, DueUnix: now + timeutil.TimeStamp(days*secondsPerDay)}
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		if err := slithub_repodeletion_model.Insert(ctx, d); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionRepoDelete, audit.ScopeFromRepository(repo),
			map[string]any{"state": "active"},
			map[string]any{"state": "pending_deletion", "due_at": RFC3339(d.DueUnix), "retention_days": days})
	}); err != nil {
		return true, err
	}
	if err := actions_service.CleanRepoScheduleTasks(ctx, repo); err != nil {
		log.Error("slithub repo deletion schedules: %v", err)
	}
	return true, nil
}
