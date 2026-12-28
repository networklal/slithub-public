// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouptransfer

import (
	"context"
	"slices"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	grouptransfer_model "gitea.dev/models/slithub/grouptransfer"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// List returns a page of the jobs with status (every status when empty); an unknown status is refused.
func List(ctx context.Context, status string, opts db.ListOptions) ([]*grouptransfer_model.Job, int64, error) {
	if status != "" && !slices.Contains(grouptransfer_model.Statuses, status) {
		return nil, 0, ruleErr(util.ErrUnprocessableContent, "status", "status: rule status: must be queued, running, done, failed or cancelled")
	}
	return grouptransfer_model.List(ctx, status, opts)
}

// change loads job id inside a transaction, applies fn and records action; util.ErrNotExist for an unknown ID.
func change(ctx context.Context, doer *user_model.User, id int64, action audit_model.Action, fn func(ctx context.Context, j *grouptransfer_model.Job) (map[string]any, error)) (*grouptransfer_model.Job, error) {
	var out *grouptransfer_model.Job
	err := db.WithTx(ctx, func(ctx context.Context) error {
		j, err := grouptransfer_model.Get(ctx, id)
		if err != nil {
			return err
		} else if j == nil {
			return util.ErrNotExist
		}
		before := map[string]any{"status": j.Status, "rule": j.Rule}
		after, err := fn(ctx, j)
		if err != nil {
			return err
		}
		if err := slithub_audit.RecordTx(ctx, doer, action, audit.ScopeFromUserID(ctx, j.OrgID), before, after); err != nil {
			return err
		}
		out, err = grouptransfer_model.Get(ctx, id)
		return err
	})
	return out, err
}

const transferStatusChanged = "transfer: rule transfer_status: the transfer changed its status meanwhile; read it again"

// Retry sets a failed job queued again; it keeps its step and the retrying administrator becomes its actor.
func Retry(ctx context.Context, doer *user_model.User, id int64) (*grouptransfer_model.Job, error) {
	return change(ctx, doer, id, ActionGroupTransferRetry, func(ctx context.Context, j *grouptransfer_model.Job) (map[string]any, error) {
		return retryJob(ctx, j, doer.ID)
	})
}

func retryJob(ctx context.Context, j *grouptransfer_model.Job, doerID int64) (map[string]any, error) {
	if j.Status != grouptransfer_model.StatusFailed {
		return nil, ruleErr(util.ErrAlreadyExist, "transfer_status", "transfer: rule transfer_status: only a failed transfer can be retried; this one is %s", j.Status)
	}
	changed, err := grouptransfer_model.Requeue(ctx, j.ID, doerID)
	if err != nil {
		return nil, err
	}
	if !changed {
		return nil, ruleErr(util.ErrAlreadyExist, "transfer_status", transferStatusChanged)
	}
	return map[string]any{"status": grouptransfer_model.StatusQueued}, nil
}

// Cancel ends a queued job, or a failed one that ran no step, so that nothing moves.
func Cancel(ctx context.Context, doer *user_model.User, id int64) (*grouptransfer_model.Job, error) {
	return change(ctx, doer, id, ActionGroupTransferCancel, cancelJob)
}

func cancelJob(ctx context.Context, j *grouptransfer_model.Job) (map[string]any, error) {
	switch {
	case j.Status == grouptransfer_model.StatusFailed && j.Step > 0:
		return nil, ruleErr(util.ErrAlreadyExist, "transfer_partial", "transfer: rule transfer_partial: this transfer already changed the group; retry it instead")
	case j.Status != grouptransfer_model.StatusQueued && j.Status != grouptransfer_model.StatusFailed:
		return nil, ruleErr(util.ErrAlreadyExist, "transfer_status", "transfer: rule transfer_status: only a queued or failed transfer can be cancelled; this one is %s", j.Status)
	}
	changed, err := grouptransfer_model.CancelIdle(ctx, j.ID)
	if err != nil {
		return nil, err
	}
	if !changed {
		return nil, ruleErr(util.ErrAlreadyExist, "transfer_status", transferStatusChanged)
	}
	return map[string]any{"status": grouptransfer_model.StatusCancelled}, nil
}
