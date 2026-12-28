// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/url"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_approval "gitea.dev/services/slithub/approval"
	slithub_mergequeue "gitea.dev/services/slithub/mergequeue"
)

const tplMergeQueue templates.TplName = "slithub/repo/merge_queue"

type mergeQueueRow struct {
	*api.SlithubMergeQueueEntry
	CanRemove, CanJump bool
}

// MergeQueue shows the queue of one target branch (BR-CR-05-019).
func MergeQueue(ctx *context.Context) {
	branches, err := mergequeue_model.Branches(ctx, ctx.Repo.Repository.ID)
	if err != nil {
		ctx.ServerError("Branches", err)
		return
	}
	branch := ctx.FormString("branch")
	if branch == "" {
		branch = slithub_mergequeue.DefaultBranchOf(ctx.Repo.Repository, branches)
	}
	list, _, err := slithub_mergequeue.List(ctx, ctx.Repo.Repository, branch, db.ListOptionsAll)
	if err != nil {
		ctx.ServerError("List", err)
		return
	}
	archived := ctx.Repo.Repository.IsArchived
	rows := make([]*mergeQueueRow, 0, len(list))
	for i, entry := range list {
		row := &mergeQueueRow{SlithubMergeQueueEntry: entry}
		if ctx.IsSigned && !archived && entry.Index > 0 {
			pr, err := issues_model.GetPullRequestByIndex(ctx, ctx.Repo.Repository.ID, entry.Index)
			if err != nil {
				ctx.ServerError("GetPullRequestByIndex", err)
				return
			}
			merge, remove, err := slithub_mergequeue.Rights(ctx, ctx.Doer, ctx.Repo.Permission, pr)
			if err != nil {
				ctx.ServerError("Rights", err)
				return
			}
			row.CanRemove, row.CanJump = remove, merge && i > 0
		}
		rows = append(rows, row)
	}
	ctx.Data["Title"] = ctx.Tr("slithub.merge_queue.title")
	ctx.Data["SlithubQueueBranches"] = branches
	ctx.Data["SlithubQueueBranch"] = branch
	ctx.Data["SlithubQueueRows"] = rows
	ctx.Data["SlithubQueueAdmin"] = !archived && (ctx.Repo.Permission.IsAdmin() || (ctx.IsSigned && ctx.Doer.IsAdmin))
	ctx.HTML(200, tplMergeQueue)
}

func mergeQueuePage(ctx *context.Context, branch string) string {
	return ctx.Repo.RepoLink + "/merge_queue?branch=" + url.QueryEscape(branch)
}

// mergeQueueDone flashes a refusal and goes back to the page the form was on.
func mergeQueueDone(ctx *context.Context, err error, fallback string) {
	var refusal *slithub_mergequeue.Refusal
	switch {
	case errors.As(err, &refusal):
		ctx.Flash.Error(refusal.Message)
	case err != nil:
		ctx.ServerError("merge queue", err)
		return
	}
	ctx.RedirectToCurrentSite(ctx.FormString("redirect_to"), fallback)
}

func mergeQueueAdmin(ctx *context.Context) bool {
	if ctx.Repo.Permission.IsAdmin() || ctx.Doer.IsAdmin {
		return true
	}
	mergeQueueDone(ctx, &slithub_mergequeue.Refusal{Status: 403, Message: slithub_mergequeue.AdminRefusal}, ctx.Repo.RepoLink+"/merge_queue")
	return false
}

// MergeQueueEnable enables the queue of a branch.
func MergeQueueEnable(ctx *context.Context) {
	if !mergeQueueAdmin(ctx) {
		return
	}
	branch := ctx.FormTrim("branch")
	_, err := slithub_mergequeue.EnableBranch(ctx, ctx.Doer, ctx.Repo.Repository, branch)
	mergeQueueDone(ctx, err, mergeQueuePage(ctx, branch))
}

// MergeQueueDisable disables a queue of this repository.
func MergeQueueDisable(ctx *context.Context) {
	if !mergeQueueAdmin(ctx) {
		return
	}
	err := slithub_mergequeue.DisableBranch(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParamInt64("id"))
	if errors.Is(err, util.ErrNotExist) {
		ctx.NotFound(nil)
		return
	}
	mergeQueueDone(ctx, err, ctx.Repo.RepoLink+"/merge_queue")
}

func mergeQueuePull(ctx *context.Context) *issues_model.PullRequest {
	pr, err := issues_model.GetPullRequestByIndex(ctx, ctx.Repo.Repository.ID, ctx.PathParamInt64("index"))
	if err != nil {
		ctx.NotFoundOrServerError("GetPullRequestByIndex", issues_model.IsErrPullRequestNotExist, err)
		return nil
	}
	return pr
}

// MergeQueueAdd adds a request to the queue of its target.
func MergeQueueAdd(ctx *context.Context) {
	pr := mergeQueuePull(ctx)
	if ctx.Written() {
		return
	}
	unmet, err := slithub_approval.Unmet(ctx, pr)
	if err != nil {
		ctx.ServerError("Unmet", err)
		return
	}
	_, err = slithub_mergequeue.Add(ctx, ctx.Doer, ctx.Repo.Permission, pr, unmet)
	mergeQueueDone(ctx, err, mergeQueuePage(ctx, pr.BaseBranch))
}

// MergeQueueRemove takes a request out of its queue.
func MergeQueueRemove(ctx *context.Context) {
	pr := mergeQueuePull(ctx)
	if ctx.Written() {
		return
	}
	err := slithub_mergequeue.Remove(ctx, ctx.Doer, ctx.Repo.Permission, pr)
	mergeQueueDone(ctx, err, mergeQueuePage(ctx, pr.BaseBranch))
}

// MergeQueueJump moves a request to the top of its queue.
func MergeQueueJump(ctx *context.Context) {
	pr := mergeQueuePull(ctx)
	if ctx.Written() {
		return
	}
	err := slithub_mergequeue.Jump(ctx, ctx.Doer, ctx.Repo.Permission, pr)
	mergeQueueDone(ctx, err, mergeQueuePage(ctx, pr.BaseBranch))
}
