// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strings"

	"gitea.dev/models/organization"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_invite "gitea.dev/services/slithub/invite"
)

// inviteError answers a refusal of the invite service with its status and rule message.
func inviteError(ctx *context.APIContext, err error) {
	if e, ok := slithub_invite.AsError(err); ok {
		ctx.APIError(e.Status, e.Msg)
		return
	}
	ctx.APIErrorAuto(err)
}

func createInvitation(ctx *context.APIContext, t slithub_invite.Target) {
	form := web.GetForm[*api.SlithubCreateInvitationOption](ctx)
	user, email := strings.TrimSpace(form.Username), strings.TrimSpace(form.Email)
	if (user == "") == (email == "") {
		ctx.APIError(http.StatusUnprocessableEntity, "who: rule who: give exactly one of username and email")
		return
	}
	if t.Repo == nil {
		team, err := organization.GetTeam(ctx, t.Org.ID, form.Team)
		if err != nil {
			if organization.IsErrTeamNotExist(err) {
				ctx.APIError(http.StatusNotFound, "team: rule exists: team not found")
			} else {
				ctx.APIErrorInternal(err)
			}
			return
		}
		t.Team = team
	}
	exp, err := slithub_invite.ParseExpiry(form.ExpiresAt)
	if err != nil {
		inviteError(ctx, err)
		return
	}
	t.SignUp = slithub_auth.MayCreateAccounts(ctx, ctx.Doer)
	res, err := slithub_invite.Invite(ctx, ctx.Doer, t, user+email, form.Role, exp)
	if err != nil {
		inviteError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, res)
}

func listInvitations(ctx *context.APIContext, t slithub_invite.Target) {
	opts := utils.GetListOptions(ctx)
	res, total, err := slithub_invite.ListInvitations(ctx, ctx.Doer, t, opts)
	if err != nil {
		inviteError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

func deleteInvitation(ctx *context.APIContext, t slithub_invite.Target) {
	if err := slithub_invite.DeleteInvitation(ctx, ctx.Doer, t, ctx.PathParamInt64("id")); err != nil {
		inviteError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func orgTarget(ctx *context.APIContext) slithub_invite.Target {
	return slithub_invite.Target{Org: ctx.Org.Organization}
}

func repoTarget(ctx *context.APIContext) slithub_invite.Target {
	return slithub_invite.Target{Repo: ctx.Repo.Repository}
}

// CreateOrgInvitation invites a user name or an e-mail address to a team
func CreateOrgInvitation(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/invitations organization slithubCreateOrgInvitation
	// ---
	// summary: Invite a user name (added at once) or an e-mail address to a team, with an optional access expiry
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
	//     "$ref": "#/definitions/SlithubCreateInvitationOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubInvitation"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "429":
	//     "$ref": "#/responses/error"
	createInvitation(ctx, orgTarget(ctx))
}

// ListOrgInvitations lists the pending e-mail invitations of the teams of an organization
func ListOrgInvitations(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/invitations organization slithubListOrgInvitations
	// ---
	// summary: List the pending e-mail invitations of the teams of an organization or subgroup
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
	//     "$ref": "#/responses/SlithubInvitationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listInvitations(ctx, orgTarget(ctx))
}

// DeleteOrgInvitation removes a pending team invitation
func DeleteOrgInvitation(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/invitations/{id} organization slithubDeleteOrgInvitation
	// ---
	// summary: Remove a pending team invitation
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization or subgroup
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: id of the invitation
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
	deleteInvitation(ctx, orgTarget(ctx))
}

// CreateRepoInvitation invites a user name or an e-mail address to a repository with a role
func CreateRepoInvitation(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/invitations repository slithubCreateRepoInvitation
	// ---
	// summary: Invite a user name (added at once) or an e-mail address to a repository with a role and an optional access expiry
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
	//     "$ref": "#/definitions/SlithubCreateInvitationOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubInvitation"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "429":
	//     "$ref": "#/responses/error"
	createInvitation(ctx, repoTarget(ctx))
}

// ListRepoInvitations lists the pending e-mail invitations of a repository
func ListRepoInvitations(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/invitations repository slithubListRepoInvitations
	// ---
	// summary: List the pending e-mail invitations of a repository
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
	//     "$ref": "#/responses/SlithubInvitationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listInvitations(ctx, repoTarget(ctx))
}

// DeleteRepoInvitation removes a pending repository invitation
func DeleteRepoInvitation(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/invitations/{id} repository slithubDeleteRepoInvitation
	// ---
	// summary: Remove a pending repository invitation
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
	//   description: id of the invitation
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
	deleteInvitation(ctx, repoTarget(ctx))
}
