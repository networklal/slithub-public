// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package transferpolicy

import (
	"context"
	"errors"
	"fmt"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/audit"
	repo_service "gitea.dev/services/repository"
	slithub_audit "gitea.dev/services/slithub/audit"
	"gitea.dev/services/slithub/repopolicy"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// ActionRepoTransferLapse is recorded when the sweep ends a transfer the recipient did not confirm in time (BR-REPO-01-020).
var ActionRepoTransferLapse = audit_model.Define("repo_transfer_lapse", "The pending transfer of repository {scope} lapsed unconfirmed.")

// recordLapse is a variable so a test can force the record to fail.
var recordLapse = slithub_audit.RecordTx

// LapseDue cancels every pending transfer older than repos.transfer_confirm_hours: the row, the recipient's
// temporary access and the pending state go, and the lapse is recorded in the same transaction (contract W18-REPO01a
// D8). One failure is logged and does not stop the others; the row is retried at the next sweep.
func LapseDue(ctx context.Context) error {
	hours := registry.Int(registry.KeyReposTransferConfirmHours, slithub_setting.ScopeInstance())
	var rows []*repo_model.RepoTransfer
	if err := db.GetEngine(ctx).Where("created_unix <= ?", int64(timeutil.TimeStampNow())-hours*3600).OrderBy("id").Find(&rows); err != nil {
		return err
	}
	var errs []error
	for _, t := range rows {
		if err := lapse(ctx, t); err != nil {
			log.Error("slithub transfer lapse of repository %d: %v", t.RepoID, err)
			errs = append(errs, fmt.Errorf("repository %d: %w", t.RepoID, err))
		}
	}
	return errors.Join(errs...)
}

func lapse(ctx context.Context, t *repo_model.RepoTransfer) error {
	return db.WithTx(ctx, func(ctx context.Context) error {
		doer, err := user_model.GetUserByID(ctx, t.DoerID)
		if user_model.IsErrUserNotExist(err) {
			doer = &user_model.User{ID: t.DoerID, Name: user_model.GhostUserName} // the initiator is gone: cancel as that ID
		} else if err != nil {
			return err
		}
		t.Doer = doer
		if err := repo_service.CancelRepositoryTransfer(ctx, t, doer); err != nil {
			if repo_model.IsErrNoPendingTransfer(err) {
				return nil // another operation won
			}
			return err
		}
		return recordLapse(ctx, user_model.NewGhostUser(), ActionRepoTransferLapse, audit.ScopeFromRepository(t.Repo),
			map[string]any{"state": "pending_transfer", "recipient": t.Recipient.Name, "created_at": repopolicy.RFC3339(t.CreatedUnix)},
			map[string]any{"state": "ready"})
	})
}
