// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package grouptransfer queues, runs and administers group transfers: a new parent, a top-level group made a
// subgroup, a subgroup made top-level (contract S44, BR-ORG-01-034). It lives apart from services/slithub/group
// because it calls services/user, which imports that package.
package grouptransfer

import (
	"context"
	"fmt"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/organization"
	grouptransfer_model "gitea.dev/models/slithub/grouptransfer"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	slithub_group "gitea.dev/services/slithub/group"
)

var (
	ActionGroupTransfer       = audit_model.Define("group_transfer", "Transferred group {scope}.")
	ActionGroupTransferRetry  = audit_model.Define("group_transfer_retry", "Retried the transfer of group {scope}.")
	ActionGroupTransferCancel = audit_model.Define("group_transfer_cancel", "Cancelled the transfer of group {scope}.")
)

// TransferOptions are the inputs of RequestTransfer; a nil NewParent asks for a top-level group, an empty NewName
// keeps the present name.
type TransferOptions struct {
	NewParent *organization.Organization
	NewName   string
}

func ruleErr(kind error, rule, format string, args ...any) error {
	return &slithub_group.RuleError{Kind: kind, Rule: rule, Msg: fmt.Sprintf(format, args...)}
}

// RequestTransfer checks a transfer at once and queues it; the cron task slithub_group_transfers runs it.
// Nothing changes yet, so no audit event is written here.
func RequestTransfer(ctx context.Context, doer *user_model.User, group *organization.Organization, opts TransferOptions) (*grouptransfer_model.Job, error) {
	plan, err := slithub_group.CheckTransfer(ctx, doer, group, opts.NewParent, opts.NewName)
	if err != nil {
		return nil, err
	}
	if active, err := grouptransfer_model.ActiveFor(ctx, group.ID); err != nil {
		return nil, err
	} else if active != nil {
		return nil, ruleErr(util.ErrAlreadyExist, "transfer_pending", "group: rule transfer_pending: %s already has a transfer that is queued or running", plan.OldPath)
	}
	job := &grouptransfer_model.Job{
		OrgID: group.ID, DoerID: doer.ID, OldParentID: plan.OldParentID, NewParentID: plan.NewParentID,
		NewName: plan.NewName, OldPath: plan.OldPath, NewPath: plan.NewPath, Status: grouptransfer_model.StatusQueued,
	}
	if err := grouptransfer_model.Insert(ctx, job); err != nil {
		return nil, err
	}
	return job, nil
}

// ToAPI renders a job.
func ToAPI(ctx context.Context, j *grouptransfer_model.Job) *structs.SlithubGroupTransfer {
	res := &structs.SlithubGroupTransfer{
		ID: j.ID, GroupID: j.OrgID, OldPath: j.OldPath, NewPath: j.NewPath, NewName: j.NewName, TopLevel: j.NewParentID == 0,
		Status: j.Status, Rule: j.Rule, Message: j.Message,
		CreatedAt: j.CreatedUnix.AsTime().UTC(), UpdatedAt: j.UpdatedUnix.AsTime().UTC(),
	}
	if j.DoerID > 0 {
		if u, err := user_model.GetUserByID(ctx, j.DoerID); err == nil {
			res.RequestedBy = u.Name
		}
	}
	return res
}
