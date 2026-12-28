// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	slithub_grouptransfer "gitea.dev/models/slithub/grouptransfer"
	"gitea.dev/modules/log"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/context"
)

// TransferState is what the state box of the group settings page shows of the newest transfer job (BR-ORG-01-034,
// X16g RX-9). It never holds the rule or the message of the job: those are internal texts.
type TransferState struct {
	Status  string
	NewPath string
	Link    bool // done: the new address answers, so it is a link
	JobID   int64
	Updated timeutil.TimeStamp
}

// transferState maps the newest job of a group to the box data; nil for a group without a job.
func transferState(job *slithub_grouptransfer.Job) *TransferState {
	if job == nil {
		return nil
	}
	st := &TransferState{Status: job.Status, NewPath: job.NewPath, Updated: job.UpdatedUnix}
	switch job.Status {
	case slithub_grouptransfer.StatusDone:
		st.Link = true
	case slithub_grouptransfer.StatusFailed:
		st.JobID = job.ID
	}
	return st
}

// transferStateData sets SlithubTransferState for the settings page; a read error is logged and the box is left out.
func transferStateData(ctx *context.Context) {
	job, err := slithub_grouptransfer.LastFor(ctx, ctx.Org.Organization.ID)
	if err != nil {
		log.Error("slithub LastFor: %v", err)
		return
	}
	ctx.Data["SlithubTransferState"] = transferState(job)
}
