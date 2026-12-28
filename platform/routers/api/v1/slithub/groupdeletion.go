// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_group "gitea.dev/services/slithub/group"
	slithub_groupdeletion "gitea.dev/services/slithub/groupdeletion"
)

// RefusePendingGroup answers 409 to a state-changing request on a group pending deletion (H4, BR-ORG-01-028 #1).
// A caller who may not see the group passes through, so the route answers as before (404, R6).
func RefusePendingGroup(ctx *context.APIContext) {
	if ctx.Req.Method == http.MethodGet || ctx.Req.Method == http.MethodHead || ctx.Org == nil || ctx.Org.Organization == nil {
		return
	}
	if slithub_group.CheckVisible(ctx, ctx.Doer, ctx.Org.Organization) != nil {
		return
	}
	if err := slithub_group.CheckWritable(ctx.Org.Organization.ID); err != nil {
		ctx.APIErrorAuto(err)
	}
}

// GetGroupDeletion returns the pending deletion of a group
func GetGroupDeletion(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/deletion organization slithubGetGroupDeletion
	// ---
	// summary: Get the pending deletion of a group
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: internal name of the group
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubGroupDeletion"
	//   "404":
	//     "$ref": "#/responses/notFound"
	d, err := slithub_groupdeletion.Get(ctx, ctx.Doer, ctx.Org.Organization)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	res, err := slithub_groupdeletion.ToAPI(ctx, ctx.Doer, d)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

// RestoreGroup restores a group pending deletion
func RestoreGroup(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/deletion/restore organization slithubRestoreGroup
	// ---
	// summary: Restore a group pending deletion
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: internal name of the group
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
	if err := slithub_groupdeletion.Restore(ctx, ctx.Doer, ctx.Org.Organization); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// PurgeGroup deletes a group pending deletion permanently
func PurgeGroup(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/deletion/purge organization slithubPurgeGroup
	// ---
	// summary: Delete a group pending deletion permanently, confirmed with its full path
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: internal name of the group
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubPurgeGroupOption"
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubPurgeGroupOption](ctx)
	if err := slithub_groupdeletion.Purge(ctx, ctx.Doer, ctx.Org.Organization, form.ConfirmPath); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// ListGroupDeletions lists every group pending deletion
func ListGroupDeletions(ctx *context.APIContext) {
	// swagger:operation GET /admin/group_deletions admin slithubListGroupDeletions
	// ---
	// summary: List the groups pending deletion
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
	//     "$ref": "#/responses/SlithubGroupDeletionList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_groupdeletion.ListPending(ctx, ctx.Doer, opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	res := make([]*api.SlithubGroupDeletion, 0, len(rows))
	for _, d := range rows {
		r, err := slithub_groupdeletion.ToAPI(ctx, ctx.Doer, d)
		if err != nil {
			ctx.APIErrorInternal(err)
			return
		}
		res = append(res, r)
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

// RecreateGroup recreates an organization from a group_purge audit event
func RecreateGroup(ctx *context.APIContext) {
	// swagger:operation POST /admin/groups/recreate admin slithubRecreateGroup
	// ---
	// summary: Recreate a deleted organization from its group_purge audit event
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubRecreateGroupOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubGroup"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubRecreateGroupOption](ctx)
	org, err := slithub_groupdeletion.Recreate(ctx, ctx.Doer, form.EventID)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusCreated, slithub_group.ToAPI(org))
}
