// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	slithub_share "gitea.dev/models/slithub/share"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_invite "gitea.dev/services/slithub/invite"
)

func createShare(ctx *context.APIContext, o slithub_invite.ShareObject) {
	form := web.GetForm[*api.SlithubCreateShareOption](ctx)
	group, err := slithub_invite.FindGroup(ctx, ctx.Doer, form.Group)
	if err != nil {
		inviteError(ctx, err)
		return
	}
	exp, err := slithub_invite.ParseExpiry(form.ExpiresAt)
	if err != nil {
		inviteError(ctx, err)
		return
	}
	res, err := slithub_invite.Share(ctx, ctx.Doer, o, group, form.MaxRole, exp)
	if err != nil {
		inviteError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, res)
}

func listShares(ctx *context.APIContext, o slithub_invite.ShareObject) {
	res, err := slithub_invite.ListShares(ctx, ctx.Doer, o)
	if err != nil {
		inviteError(ctx, err)
		return
	}
	pageShares(ctx, res)
}

// pageShares answers one page of res with X-Total-Count and Link (R6, X12-40).
// shortcut: the services return the whole bounded list; paging moves into the model query if lists grow.
func pageShares(ctx *context.APIContext, res []*api.SlithubShare) {
	opts := utils.GetListOptions(ctx)
	skip, take := opts.GetSkipTake()
	n := len(res)
	ctx.SetLinkHeader(int64(n), opts.PageSize)
	ctx.SetTotalCountHeader(int64(n))
	ctx.JSON(http.StatusOK, res[min(skip, n):min(skip+take, n)])
}

func deleteShare(ctx *context.APIContext, o slithub_invite.ShareObject) {
	if err := slithub_invite.Unshare(ctx, ctx.Doer, o, ctx.PathParamInt64("group_id")); err != nil {
		inviteError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func orgObject(ctx *context.APIContext) slithub_invite.ShareObject {
	return slithub_invite.ShareObject{Group: ctx.Org.Organization}
}

func repoObject(ctx *context.APIContext) slithub_invite.ShareObject {
	return slithub_invite.ShareObject{Repo: ctx.Repo.Repository}
}

// ListOrgShares lists the shares of a group, or with direction=received the shares it received
func ListOrgShares(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/shares organization slithubListOrgShares
	// ---
	// summary: List the shares of a group with other groups, or the shares it received
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization or subgroup
	//   type: string
	//   required: true
	// - name: direction
	//   in: query
	//   description: set to received to list the shares the group received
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
	//     "$ref": "#/responses/SlithubShareList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	if ctx.FormString("direction") == "received" {
		res, err := slithub_invite.ListReceived(ctx, ctx.Doer, ctx.Org.Organization)
		if err != nil {
			inviteError(ctx, err)
			return
		}
		pageShares(ctx, res)
		return
	}
	listShares(ctx, orgObject(ctx))
}

// CreateOrgShare shares a group with another group at a maximum role
func CreateOrgShare(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/shares organization slithubCreateOrgShare
	// ---
	// summary: Share a group with another group at a maximum role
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
	//     "$ref": "#/definitions/SlithubCreateShareOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubShare"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createShare(ctx, orgObject(ctx))
}

// DeleteOrgShare removes a share of a group
func DeleteOrgShare(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/shares/{group_id} organization slithubDeleteOrgShare
	// ---
	// summary: Remove the share of a group with another group
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization or subgroup
	//   type: string
	//   required: true
	// - name: group_id
	//   in: path
	//   description: id of the receiving group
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
	deleteShare(ctx, orgObject(ctx))
}

// ListRepoShares lists the shares of a repository
func ListRepoShares(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/shares repository slithubListRepoShares
	// ---
	// summary: List the shares of a repository with groups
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
	//     "$ref": "#/responses/SlithubShareList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listShares(ctx, repoObject(ctx))
}

// CreateRepoShare shares a repository with a group at a maximum role
func CreateRepoShare(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/shares repository slithubCreateRepoShare
	// ---
	// summary: Share a repository with a group at a maximum role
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
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateShareOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubShare"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createShare(ctx, repoObject(ctx))
}

// DeleteRepoShare removes a share of a repository
func DeleteRepoShare(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/shares/{group_id} repository slithubDeleteRepoShare
	// ---
	// summary: Remove the share of a repository with a group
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
	// - name: group_id
	//   in: path
	//   description: id of the receiving group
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
	deleteShare(ctx, repoObject(ctx))
}

// GetSharePolicy reads the sharing policy of an organisation
func GetSharePolicy(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/share_policy organization slithubGetSharePolicy
	// ---
	// summary: Get the sharing policy of an organization
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization or subgroup
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSharePolicy"
	//   "404":
	//     "$ref": "#/responses/notFound"
	on, err := slithub_share.PreventSharing(ctx, ctx.Org.Organization.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubSharePolicy{PreventSharing: on})
}

// SetSharePolicy changes the sharing policy of an organisation
func SetSharePolicy(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/share_policy organization slithubSetSharePolicy
	// ---
	// summary: Set the sharing policy of an organization; preventing sharing removes every existing share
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
	//     "$ref": "#/definitions/SlithubSharePolicy"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSharePolicy"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	form := web.GetForm[*api.SlithubSharePolicy](ctx)
	removed, err := slithub_invite.SetPreventSharing(ctx, ctx.Doer, ctx.Org.Organization, form.PreventSharing)
	if err != nil {
		inviteError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubSharePolicy{PreventSharing: form.PreventSharing, RemovedShares: removed})
}
