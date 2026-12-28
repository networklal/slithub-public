// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-MIG-04-008

import (
	"errors"
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"
)

// BulkReassignPlaceholders asks many users to take the activity of placeholders
func BulkReassignPlaceholders(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/placeholders/reassign organization orgBulkReassignPlaceholders
	// ---
	// summary: Ask users to take the activity of many placeholders
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubPlaceholderReassignOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubPlaceholderBulkResult"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubPlaceholderReassignOption](ctx)
	rows := make([]slithub_placeholder.BulkRow, len(form.Reassignments))
	for i, r := range form.Reassignments {
		rows[i] = slithub_placeholder.BulkRow{N: i + 1, Placeholder: r.Placeholder, Target: r.Target}
	}
	res, err := slithub_placeholder.Bulk(ctx, ctx.Doer, ctx.Org.Organization, rows)
	if errors.Is(err, util.ErrInvalidArgument) {
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
		return
	} else if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	out := &api.SlithubPlaceholderBulkResult{Processed: res.Processed, Failed: res.Failed, Skipped: res.Skipped, Results: []api.SlithubPlaceholderRowResult{}}
	for _, r := range res.Rows {
		out.Results = append(out.Results, api.SlithubPlaceholderRowResult{Placeholder: r.Placeholder, Target: r.Target, Status: r.Status, Reason: r.Reason})
	}
	ctx.JSON(http.StatusOK, out)
}
