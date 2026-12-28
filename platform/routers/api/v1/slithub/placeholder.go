// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_placeholder "gitea.dev/services/slithub/placeholder"
)

func toReassignment(v *slithub_placeholder.RequestView) *api.SlithubReassignment {
	if v == nil {
		return nil
	}
	return &api.SlithubReassignment{ID: v.ID, Target: v.Target, State: v.State, Reported: v.Reported, CreatedAt: v.Created.AsTime().UTC(), UpdatedAt: v.Updated.AsTime().UTC()}
}

// ListOrgPlaceholders lists the organisation's placeholders
func ListOrgPlaceholders(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/placeholders organization orgListPlaceholders
	// ---
	// summary: List the placeholders of imported activity in the organisation
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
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
	//     "$ref": "#/responses/SlithubPlaceholderList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_placeholder.List(ctx, ctx.Doer, ctx.Org.Organization, opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	out := make([]*api.SlithubPlaceholder, 0, len(rows))
	for _, r := range rows {
		memberships := make([]api.SlithubPlaceholderMembership, 0, len(r.Memberships))
		for _, m := range r.Memberships {
			memberships = append(memberships, api.SlithubPlaceholderMembership{Repository: m.Repository, Permission: m.Permission})
		}
		out = append(out, &api.SlithubPlaceholder{
			ID: r.ID, Login: r.Login, SourceUserID: r.SourceUserID, SourceUsername: r.SourceUsername, SourceDisplayName: r.SourceDisplayName,
			SourceHost: r.SourceHost, ImportType: r.ImportType, CreatedAt: r.CreatedUnix.AsTime().UTC(), Memberships: memberships,
			Reassignment: toReassignment(r.Reassignment),
		})
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, out)
}

// ReassignOrgPlaceholder asks a user to take a placeholder's activity
func ReassignOrgPlaceholder(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/placeholders/{placeholder}/reassign organization orgReassignPlaceholder
	// ---
	// summary: Ask a user to take a placeholder's activity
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
	// - name: placeholder
	//   in: path
	//   description: ID or login of the placeholder
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubReassignOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubReassignment"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubReassignOption](ctx)
	r, err := slithub_placeholder.Request(ctx, ctx.Doer, ctx.Org.Organization, ctx.PathParam("placeholder"), form.Target)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusCreated, toReassignment(r))
}

// CancelOrgPlaceholderReassignment cancels the pending request of a placeholder
func CancelOrgPlaceholderReassignment(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/placeholders/{placeholder}/reassign organization orgCancelPlaceholderReassignment
	// ---
	// summary: Cancel the pending reassignment of a placeholder
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: placeholder
	//   in: path
	//   description: ID or login of the placeholder
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	if err := slithub_placeholder.Cancel(ctx, ctx.Doer, ctx.Org.Organization, ctx.PathParam("placeholder")); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
