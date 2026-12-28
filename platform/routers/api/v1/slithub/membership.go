// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_collab "gitea.dev/services/slithub/collab"
)

// ListGroupMemberships lists the memberships of a group with role and source
func ListGroupMemberships(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/memberships organization slithubListGroupMemberships
	// ---
	// summary: List the memberships of a group, direct and inherited, with role and source
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization or subgroup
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
	//     "$ref": "#/responses/SlithubGroupMembershipList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	res, total, err := slithub_collab.ListGroupMemberships(ctx, ctx.Doer, ctx.Org.Organization, opts)
	if err != nil {
		collabError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

// AddGroupMembership adds a user to a group as owner or member
func AddGroupMembership(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/memberships organization slithubAddGroupMembership
	// ---
	// summary: Add a user to a group as owner or member; a role lower than the user already holds is refused
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization or subgroup
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubAddMembershipOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubGroupMembership"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubAddMembershipOption](ctx)
	org := ctx.Org.Organization
	if err := slithub_collab.CanAddGroupMember(ctx, ctx.Doer, org); err != nil {
		collabError(ctx, err)
		return
	}
	target, err := user_model.GetUserByName(ctx, form.Username)
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			ctx.APIError(http.StatusUnprocessableEntity, "group: rule user: "+form.Username+" does not exist")
		} else {
			ctx.APIErrorInternal(err)
		}
		return
	}
	res, err := slithub_collab.AddGroupMember(ctx, ctx.Doer, org, target, form.Role)
	if err != nil {
		collabError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, res)
}
