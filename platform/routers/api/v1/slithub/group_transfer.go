// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_grouptransfer "gitea.dev/services/slithub/grouptransfer"
)

// AdminListGroupTransfers lists the group transfer jobs
func AdminListGroupTransfers(ctx *context.APIContext) {
	// swagger:operation GET /admin/groups/transfers admin slithubAdminListGroupTransfers
	// ---
	// summary: List group transfer jobs (BR-ORG-01-034)
	// produces:
	// - application/json
	// parameters:
	// - name: status
	//   in: query
	//   description: queued, running, done, failed or cancelled; every status when empty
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
	//     "$ref": "#/responses/SlithubGroupTransferList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	opts := utils.GetListOptions(ctx)
	jobs, total, err := slithub_grouptransfer.List(ctx, ctx.FormString("status"), opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	res := make([]*api.SlithubGroupTransfer, 0, len(jobs))
	for _, j := range jobs {
		res = append(res, slithub_grouptransfer.ToAPI(ctx, j))
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

// AdminRetryGroupTransfer queues a failed group transfer again
func AdminRetryGroupTransfer(ctx *context.APIContext) {
	// swagger:operation POST /admin/groups/transfers/{id}/retry admin slithubAdminRetryGroupTransfer
	// ---
	// summary: Retry a failed group transfer (BR-ORG-01-034)
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: job ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubGroupTransfer"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	job, err := slithub_grouptransfer.Retry(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_grouptransfer.ToAPI(ctx, job))
}

// AdminCancelGroupTransfer cancels a queued group transfer
func AdminCancelGroupTransfer(ctx *context.APIContext) {
	// swagger:operation POST /admin/groups/transfers/{id}/cancel admin slithubAdminCancelGroupTransfer
	// ---
	// summary: Cancel a queued group transfer, or a failed one that changed nothing (BR-ORG-01-034)
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: job ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubGroupTransfer"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	job, err := slithub_grouptransfer.Cancel(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_grouptransfer.ToAPI(ctx, job))
}
