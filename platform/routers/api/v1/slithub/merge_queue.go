// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_approval "gitea.dev/services/slithub/approval"
	slithub_mergequeue "gitea.dev/services/slithub/mergequeue"
)

func mergeQueueError(ctx *context.APIContext, err error) {
	var refusal *slithub_mergequeue.Refusal
	if errors.As(err, &refusal) {
		ctx.APIError(refusal.Status, refusal.Message)
		return
	}
	ctx.APIErrorInternal(err)
}

func mergeQueueBranch(b *mergequeue_model.Branch) *api.SlithubMergeQueueBranch {
	return &api.SlithubMergeQueueBranch{ID: b.ID, Branch: b.BranchName, Created: b.CreatedUnix.AsTime()}
}

// mergeQueueAdmin keeps a token or role that limits the caller's rights in force, which the service cannot see.
func mergeQueueAdmin(ctx *context.APIContext) bool {
	if ctx.IsUserRepoAdmin() || ctx.IsUserSiteAdmin() {
		return true
	}
	ctx.APIError(http.StatusForbidden, slithub_mergequeue.AdminRefusal)
	return false
}

// ListMergeQueueBranches lists the branches with a merge queue
func ListMergeQueueBranches(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/merge_queue/branches repository slithubListMergeQueueBranches
	// ---
	// summary: List the branches with a merge queue
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: page
	//   in: query
	//   description: page number of results to return (1-based)
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubMergeQueueBranchList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	rows, err := mergequeue_model.Branches(ctx, ctx.Repo.Repository.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	page := utils.GetListOptions(ctx)
	ctx.SetLinkHeader(int64(len(rows)), page.PageSize)
	ctx.SetTotalCountHeader(int64(len(rows)))
	list := []*api.SlithubMergeQueueBranch{}
	for _, b := range util.PaginateSlice(rows, page.Page, page.PageSize) {
		list = append(list, mergeQueueBranch(b))
	}
	ctx.JSON(http.StatusOK, list)
}

// EnableMergeQueue enables a merge queue on a branch
func EnableMergeQueue(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/merge_queue/branches repository slithubEnableMergeQueue
	// ---
	// summary: Enable a merge queue on a branch
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubMergeQueueBranchOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubMergeQueueBranch"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	if !mergeQueueAdmin(ctx) {
		return
	}
	form := web.GetForm[*api.SlithubMergeQueueBranchOption](ctx)
	row, err := slithub_mergequeue.EnableBranch(ctx, ctx.Doer, ctx.Repo.Repository, form.Branch)
	if err != nil {
		mergeQueueError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, mergeQueueBranch(row))
}

// DisableMergeQueue disables a merge queue of this repository
func DisableMergeQueue(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/merge_queue/branches/{id} repository slithubDisableMergeQueue
	// ---
	// summary: Disable a merge queue and remove its requests
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: id of the merge queue
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	if !mergeQueueAdmin(ctx) {
		return
	}
	err := slithub_mergequeue.DisableBranch(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParamInt64("id"))
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.APIError(http.StatusNotFound, "merge queue not found")
	case err != nil:
		mergeQueueError(ctx, err)
	default:
		ctx.Status(http.StatusNoContent)
	}
}

// ListMergeQueueEntries lists the requests in a merge queue
func ListMergeQueueEntries(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/merge_queue/entries repository slithubListMergeQueueEntries
	// ---
	// summary: List the requests in the merge queue of a branch, in order
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: branch
	//   in: query
	//   description: target branch, by default the default branch or the first with a queue
	//   type: string
	// - name: page
	//   in: query
	//   description: page number of results to return (1-based)
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubMergeQueueEntryList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	branch := ctx.FormString("branch")
	if branch == "" {
		rows, err := mergequeue_model.Branches(ctx, ctx.Repo.Repository.ID)
		if err != nil {
			ctx.APIErrorInternal(err)
			return
		}
		branch = slithub_mergequeue.DefaultBranchOf(ctx.Repo.Repository, rows)
	}
	writeMergeQueue(ctx, branch, utils.GetListOptions(ctx))
}

func writeMergeQueue(ctx *context.APIContext, branch string, page db.ListOptions) {
	list, total, err := slithub_mergequeue.List(ctx, ctx.Repo.Repository, branch, page)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.SetLinkHeader(total, page.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, list)
}

func mergeQueuePull(ctx *context.APIContext) *issues_model.PullRequest {
	pr, err := issues_model.GetPullRequestByIndex(ctx, ctx.Repo.Repository.ID, ctx.PathParamInt64("index"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return nil
	}
	return pr
}

func writeMergeQueueEntry(ctx *context.APIContext, status int, e *mergequeue_model.Entry) {
	view, err := slithub_mergequeue.View(ctx, ctx.Repo.Repository, e)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(status, view)
}

// GetMergeQueueEntry returns the queue entry of a request
func GetMergeQueueEntry(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/pulls/{index}/merge_queue repository slithubGetMergeQueueEntry
	// ---
	// summary: Get the live or latest merge queue entry of a pull request
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: index
	//   in: path
	//   description: index of the pull request
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubMergeQueueEntry"
	//   "404":
	//     "$ref": "#/responses/notFound"
	pr := mergeQueuePull(ctx)
	if ctx.Written() {
		return
	}
	e, err := mergequeue_model.LatestEntryByPull(ctx, pr.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	} else if e == nil {
		ctx.APIError(http.StatusNotFound, "This change request is not in the merge queue")
		return
	}
	writeMergeQueueEntry(ctx, http.StatusOK, e)
}

// AddMergeQueueEntry adds a request to the merge queue
func AddMergeQueueEntry(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/pulls/{index}/merge_queue repository slithubAddMergeQueueEntry
	// ---
	// summary: Add a pull request to the merge queue of its target branch
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: index
	//   in: path
	//   description: index of the pull request
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubMergeQueueEntry"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	pr := mergeQueuePull(ctx)
	if ctx.Written() {
		return
	}
	unmet, err := slithub_approval.Unmet(ctx, pr)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	e, err := slithub_mergequeue.Add(ctx, ctx.Doer, ctx.Repo.Permission, pr, unmet)
	if err != nil {
		mergeQueueError(ctx, err)
		return
	}
	writeMergeQueueEntry(ctx, http.StatusCreated, e)
}

// RemoveMergeQueueEntry removes a request from the merge queue
func RemoveMergeQueueEntry(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/pulls/{index}/merge_queue repository slithubRemoveMergeQueueEntry
	// ---
	// summary: Remove a pull request from the merge queue
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: index
	//   in: path
	//   description: index of the pull request
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	pr := mergeQueuePull(ctx)
	if ctx.Written() {
		return
	}
	if err := slithub_mergequeue.Remove(ctx, ctx.Doer, ctx.Repo.Permission, pr); err != nil {
		mergeQueueError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// JumpMergeQueueEntry moves a request to the top of the merge queue
func JumpMergeQueueEntry(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/pulls/{index}/merge_queue/jump repository slithubJumpMergeQueueEntry
	// ---
	// summary: Move a pull request to the top of the merge queue
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: index
	//   in: path
	//   description: index of the pull request
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubMergeQueueEntryList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	pr := mergeQueuePull(ctx)
	if ctx.Written() {
		return
	}
	if err := slithub_mergequeue.Jump(ctx, ctx.Doer, ctx.Repo.Permission, pr); err != nil {
		mergeQueueError(ctx, err)
		return
	}
	writeMergeQueue(ctx, pr.BaseBranch, utils.GetListOptions(ctx))
}
