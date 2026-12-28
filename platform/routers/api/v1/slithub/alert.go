// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"time"

	api "gitea.dev/modules/structs"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_obs "gitea.dev/services/slithub/obs"
)

// ListAlerts lists the observability alerts, newest first
func ListAlerts(ctx *context.APIContext) {
	// swagger:operation GET /admin/alerts admin adminListAlerts
	// ---
	// summary: Lists the observability alerts, newest first
	// produces:
	// - application/json
	// parameters:
	// - name: state
	//   in: query
	//   description: firing or resolved; empty lists both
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
	//     "$ref": "#/responses/SlithubAlertList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_obs.ListAlerts(ctx, ctx.Doer, ctx.FormString("state"), opts.Page, opts.PageSize)
	switch {
	case errors.Is(err, slithub_obs.ErrInvalidState):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
		return
	case errors.Is(err, slithub_obs.ErrNotFound):
		ctx.APIErrorNotFound()
		return
	case err != nil:
		ctx.APIErrorInternal(err)
		return
	}
	res := make([]*api.SlithubAlert, 0, len(rows))
	for _, a := range rows {
		v := &api.SlithubAlert{
			ID: a.ID, Rule: a.Rule, State: a.State, Value: a.Value, Threshold: a.Threshold,
			FiredAt: time.Unix(a.FiredUnix, 0).UTC(), LastSeenAt: time.Unix(a.LastSeenUnix, 0).UTC(),
		}
		if a.ResolvedUnix > 0 {
			t := time.Unix(a.ResolvedUnix, 0).UTC()
			v.ResolvedAt = &t
		}
		res = append(res, v)
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}
