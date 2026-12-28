// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/modules/util"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_erasure "gitea.dev/services/slithub/erasure"
)

func erasureError(ctx *context.APIContext, err error) {
	switch {
	case slithub_erasure.IsRefusal(err):
		ctx.APIError(slithub_erasure.RefusalStatus(err), err.Error())
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.APIError(http.StatusForbidden, "only a site administrator can manage erasure requests")
	default:
		ctx.APIErrorInternal(err)
	}
}

// ListErasures lists the account deletion and erasure requests
func ListErasures(ctx *context.APIContext) {
	// swagger:operation GET /admin/erasures admin adminListErasures
	// ---
	// summary: List account deletion and erasure requests, newest first
	// produces:
	// - application/json
	// parameters:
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
	//     "$ref": "#/responses/SlithubErasureList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	opts := utils.GetListOptions(ctx)
	list, total, err := slithub_erasure.List(ctx, ctx.Doer, opts)
	if err != nil {
		erasureError(ctx, err)
		return
	}
	res := make([]*api.SlithubErasure, len(list))
	for i, r := range list {
		res[i] = slithub_erasure.ToAPI(r)
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

// CreateErasure submits an account deletion or erasure request
func CreateErasure(ctx *context.APIContext) {
	// swagger:operation POST /admin/erasures admin adminCreateErasure
	// ---
	// summary: Submit an account deletion or erasure request; the cron task slithub_run_due_erasures runs it
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateErasureOption"
	// responses:
	//   "202":
	//     "$ref": "#/responses/SlithubErasure"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubCreateErasureOption](ctx)
	opts := slithub_erasure.SubmitOptions{Kind: form.Kind, UserID: form.UserID, DeleteContributions: form.DeleteContributions}
	if im := form.Imported; im != nil {
		opts.Imported, opts.ServiceType, opts.OriginalHost, opts.OriginalAuthorID = true, im.ServiceType, im.OriginalHost, im.OriginalAuthorID
	}
	r, err := slithub_erasure.Submit(ctx, ctx.Doer, opts)
	if err != nil {
		erasureError(ctx, err)
		return
	}
	ctx.JSON(http.StatusAccepted, slithub_erasure.ToAPI(r))
}

// GetErasure returns one request and its report
func GetErasure(ctx *context.APIContext) {
	// swagger:operation GET /admin/erasures/{id} admin adminGetErasure
	// ---
	// summary: Get an account deletion or erasure request and its report
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: request ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubErasure"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	r, err := slithub_erasure.Get(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		erasureError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_erasure.ToAPI(r))
}

// CancelErasure cancels a pending or failed request and restores the account's flags
func CancelErasure(ctx *context.APIContext) {
	// swagger:operation POST /admin/erasures/{id}/cancel admin adminCancelErasure
	// ---
	// summary: Cancel a pending or failed request; the account's sign-in and role flags return to their values at submit
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: request ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubErasure"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	r, err := slithub_erasure.Cancel(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		erasureError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_erasure.ToAPI(r))
}
