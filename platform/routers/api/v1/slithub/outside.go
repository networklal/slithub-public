// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strconv"

	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_invite "gitea.dev/services/slithub/invite"
	slithub_outside "gitea.dev/services/slithub/outside"
)

// outside collaborators API (contract S32 sections 4.5 to 4.8, BR-IAM-04-024)

func outsideUser(ctx *context.APIContext) *user_model.User {
	u, err := user_model.GetUserByName(ctx, ctx.PathParam("username"))
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			ctx.APIErrorNotFound("user not found")
		} else {
			ctx.APIErrorInternal(err)
		}
		return nil
	}
	return u
}

func pagedJSON[T any](ctx *context.APIContext, rows []T, total int64, err error, pageSize int) {
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.SetLinkHeader(total, pageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, rows)
}

// ListOutsideCollaborators lists the outside collaborators of the organization
func ListOutsideCollaborators(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/outside_collaborators organization slithubListOutsideCollaborators
	// ---
	// summary: List the non-members with collaborations on repositories of the organization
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
	//     "$ref": "#/responses/SlithubOutsideCollaboratorList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_outside.ListOutsideCollaborators(ctx, ctx.Doer, ctx.Org.Organization, opts)
	pagedJSON(ctx, rows, total, err, opts.PageSize)
}

// ConvertToOutside converts a member to an outside collaborator of selected repositories
func ConvertToOutside(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/outside_collaborators/{username} organization slithubConvertToOutside
	// ---
	// summary: Convert a member to an outside collaborator of selected repositories
	// consumes:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: username
	//   in: path
	//   description: user name
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubConvertOutsideOption"
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	u := outsideUser(ctx)
	if u == nil {
		return
	}
	form := web.GetForm[*api.SlithubConvertOutsideOption](ctx)
	if err := slithub_outside.ConvertToOutside(ctx, ctx.Doer, ctx.Org.Organization, u, form.Repositories, form.Permission); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// ConvertToMember converts an outside collaborator to a member of teams
func ConvertToMember(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/outside_collaborators/{username}/membership organization slithubConvertToMember
	// ---
	// summary: Convert an outside collaborator to a member of teams
	// consumes:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: username
	//   in: path
	//   description: user name
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubConvertMemberOption"
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	u := outsideUser(ctx)
	if u == nil {
		return
	}
	form := web.GetForm[*api.SlithubConvertMemberOption](ctx)
	if err := slithub_outside.ConvertToMember(ctx, ctx.Doer, ctx.Org.Organization, u, form.Teams); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// ListFormerMembers lists the stored access of removed members
func ListFormerMembers(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/former_members organization slithubListFormerMembers
	// ---
	// summary: List the stored access of removed members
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
	//     "$ref": "#/responses/SlithubFormerAccessList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_outside.ListFormerMembers(ctx, ctx.Doer, ctx.Org.Organization, opts)
	pagedJSON(ctx, rows, total, err, opts.PageSize)
}

// ReinstateMember restores the earlier access of a removed member
func ReinstateMember(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/former_members/{username}/reinstate organization slithubReinstateMember
	// ---
	// summary: Restore the earlier access of a removed member
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: username
	//   in: path
	//   description: user name
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	u := outsideUser(ctx)
	if u == nil {
		return
	}
	if err := slithub_outside.ReinstateMember(ctx, ctx.Doer, ctx.Org.Organization, u); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// ListFormerCollaborators lists the stored access of removed collaborators
func ListFormerCollaborators(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/former_collaborators repository slithubListFormerCollaborators
	// ---
	// summary: List the stored access of removed collaborators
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
	//     "$ref": "#/responses/SlithubFormerAccessList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_outside.ListFormerCollaborators(ctx, ctx.Doer, ctx.Repo.Repository, opts)
	pagedJSON(ctx, rows, total, err, opts.PageSize)
}

// ReinstateCollaborator restores the earlier access of a removed collaborator
func ReinstateCollaborator(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/former_collaborators/{collaborator}/reinstate repository slithubReinstateCollaborator
	// ---
	// summary: Restore the earlier access of a removed collaborator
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
	// - name: collaborator
	//   in: path
	//   description: user name of the former collaborator
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	u, err := user_model.GetUserByName(ctx, ctx.PathParam("collaborator"))
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			ctx.APIErrorNotFound("user not found")
		} else {
			ctx.APIErrorInternal(err)
		}
		return
	}
	if err := slithub_outside.ReinstateCollaborator(ctx, ctx.Doer, ctx.Repo.Repository, u); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// CancelOrgInvitationsFor cancels every pending invitation of an address
func CancelOrgInvitationsFor(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/invitations organization slithubCancelOrgInvitationsFor
	// ---
	// summary: Cancel every pending invitation of an address to the organization's teams and repositories
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: email
	//   in: query
	//   description: address of the invitations
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	n, err := slithub_invite.CancelAllFor(ctx, ctx.Doer, ctx.Org.Organization, ctx.FormString("email"))
	if err != nil {
		inviteError(ctx, err)
		return
	}
	ctx.RespHeader().Set("X-Total-Count", strconv.Itoa(n))
	ctx.Status(http.StatusNoContent)
}
