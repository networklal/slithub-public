// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repopolicy

import (
	"context"
	"errors"
	"fmt"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
)

// ErrNoAcceptCheck refuses an accept without a destination policy.
var ErrNoAcceptCheck = errors.New("repository transfer accept: no destination check")

// TransferLapsedError refuses the accept of a transfer that waited longer than repos.transfer_confirm_hours (020 #3).
type TransferLapsedError struct {
	Transfer string // owner/repo
	To       string
	Hours    int64
}

func (e *TransferLapsedError) Error() string {
	return fmt.Sprintf("repository transfer: rule %s: the transfer of %s to %s was not confirmed within %d hours and has lapsed", registry.KeyReposTransferConfirmHours, e.Transfer, e.To, e.Hours)
}

// Unwrap makes the refusal a 404 for callers that map ErrNotExist.
func (e *TransferLapsedError) Unwrap() error { return util.ErrNotExist }

// TransferLapsed is the number of hours the transfer t may wait and whether it has waited longer; created_unix is the
// start (A-343 (3)).
func TransferLapsed(t *repo_model.RepoTransfer) (hours int64, lapsed bool) {
	hours = registry.Int(registry.KeyReposTransferConfirmHours, slithub_setting.ScopeInstance())
	return hours, int64(t.CreatedUnix)+hours*3600 <= int64(timeutil.TimeStampNow())
}

// CheckAcceptTransfer checks the actor, the confirmation window and the destination policy on the loaded transfer.
func CheckAcceptTransfer(ctx context.Context, t *repo_model.RepoTransfer, doer *user_model.User, check func(context.Context, *user_model.User) error) error {
	if check == nil {
		return ErrNoAcceptCheck
	}
	allowed := t.RecipientID == doer.ID
	if t.Recipient.IsOrganization() {
		var err error
		if allowed, err = organization.CanCreateOrgRepo(ctx, t.RecipientID, doer.ID); err != nil {
			return err
		}
	}
	if !allowed {
		return util.ErrPermissionDenied
	}
	if hours, lapsed := TransferLapsed(t); lapsed {
		return &TransferLapsedError{Transfer: t.Repo.FullName(), To: t.Recipient.Name, Hours: hours}
	}
	return check(ctx, t.Recipient)
}

// DeletePendingTransfer removes only the expected row and reports whether it was present.
// Callers run it as the first write of the transaction so a later failure restores the row.
func DeletePendingTransfer(ctx context.Context, t *repo_model.RepoTransfer) (bool, error) {
	if t.ID <= 0 || t.RepoID <= 0 {
		return false, nil
	}
	n, err := db.GetEngine(ctx).Where("id = ? AND repo_id = ?", t.ID, t.RepoID).Delete(&repo_model.RepoTransfer{})
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// ClaimPendingTransfer requires an accept to consume its pending row. Immediate transfers pass nil.
func ClaimPendingTransfer(ctx context.Context, t *repo_model.RepoTransfer) error {
	if t == nil {
		return nil
	}
	ok, err := DeletePendingTransfer(ctx, t)
	if err != nil {
		return err
	}
	if !ok {
		return repo_model.ErrNoPendingRepoTransfer{RepoID: t.RepoID}
	}
	return nil
}
