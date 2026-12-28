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
	"gitea.dev/services/convert"
	slithub_collab "gitea.dev/services/slithub/collab"
)

// collabError answers a collab error: RuleError and util kinds by their status and message, else 500.
func collabError(ctx *context.APIContext, err error) {
	ctx.APIErrorAuto(err)
}

// pathUser loads the {username} path user; false (answered 404) when absent.
func pathUser(ctx *context.APIContext) (*user_model.User, bool) {
	u, err := user_model.GetUserByName(ctx, ctx.PathParam("username"))
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			ctx.APIErrorNotFound()
		} else {
			ctx.APIErrorInternal(err)
		}
		return nil, false
	}
	return u, true
}

// ReqTeamEdit admits owners and, for name and description only, team maintainers to PATCH /teams/{id} (BR-IAM-04-027).
func ReqTeamEdit(ctx *context.APIContext) {
	form := web.GetForm[*api.EditTeamOption](ctx)
	if err := slithub_collab.CheckTeamEdit(ctx, ctx.Doer, ctx.Org.Team, form); err != nil {
		collabError(ctx, err)
	}
}

// ReqTeamMemberChange admits owners and team maintainers to add or remove team members (BR-IAM-04-027, -006).
func ReqTeamMemberChange(ctx *context.APIContext) {
	u, ok := pathUser(ctx)
	if !ok {
		return
	}
	if err := slithub_collab.CheckTeamMemberChange(ctx, ctx.Doer, ctx.Org.Team, u, ctx.Req.Method == http.MethodPut); err != nil {
		collabError(ctx, err)
	}
}

// ReqTeamCreate applies teams.creation to POST /orgs/{org}/teams (BR-IAM-04-028).
func ReqTeamCreate(ctx *context.APIContext) {
	form := web.GetForm[*api.CreateTeamOption](ctx)
	if err := slithub_collab.CheckTeamCreate(ctx, ctx.Doer, ctx.Org.Organization, form); err != nil {
		collabError(ctx, err)
	}
}

// RefuseOwnerSelfChange refuses an owner removing themselves from the organisation (BR-IAM-04-006).
func RefuseOwnerSelfChange(ctx *context.APIContext) {
	u, err := user_model.GetUserByName(ctx, ctx.PathParam("username"))
	if err != nil {
		return // upstream answers
	}
	if err := slithub_collab.CheckOwnerSelfChange(ctx, ctx.Doer, ctx.Org.Organization.ID, nil, u); err != nil {
		collabError(ctx, err)
	}
}

// ListTeamMaintainers lists the maintainers of a team
func ListTeamMaintainers(ctx *context.APIContext) {
	// swagger:operation GET /teams/{id}/maintainers organization slithubListTeamMaintainers
	// ---
	// summary: List the maintainers of a team
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the team
	//   type: integer
	//   format: int64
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
	//     "$ref": "#/responses/UserList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	users, total, err := slithub_collab.ListMaintainers(ctx, ctx.Doer, ctx.Org.Team, opts)
	if err != nil {
		collabError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, convert.ToUsers(ctx, ctx.Doer, users))
}

func setTeamMaintainer(ctx *context.APIContext, on bool) {
	u, ok := pathUser(ctx)
	if !ok {
		return
	}
	if err := slithub_collab.SetMaintainers(ctx, ctx.Doer, ctx.Org.Team, []*user_model.User{u}, on); err != nil {
		collabError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// AddTeamMaintainer makes a team member maintainer of the team
func AddTeamMaintainer(ctx *context.APIContext) {
	// swagger:operation PUT /teams/{id}/maintainers/{username} organization slithubAddTeamMaintainer
	// ---
	// summary: Make a team member maintainer of the team
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the team
	//   type: integer
	//   format: int64
	//   required: true
	// - name: username
	//   in: path
	//   description: username of the team member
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
	setTeamMaintainer(ctx, true)
}

// RemoveTeamMaintainer removes the maintainer flag of a team member
func RemoveTeamMaintainer(ctx *context.APIContext) {
	// swagger:operation DELETE /teams/{id}/maintainers/{username} organization slithubRemoveTeamMaintainer
	// ---
	// summary: Remove the maintainer flag of a team member
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the team
	//   type: integer
	//   format: int64
	//   required: true
	// - name: username
	//   in: path
	//   description: username of the team member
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
	setTeamMaintainer(ctx, false)
}

// GetTeamParent returns the parent and child teams of a team
func GetTeamParent(ctx *context.APIContext) {
	// swagger:operation GET /teams/{id}/parent organization slithubGetTeamParent
	// ---
	// summary: Get the parent and child teams of a team
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the team
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubTeamParent"
	//   "404":
	//     "$ref": "#/responses/notFound"
	res, err := slithub_collab.GetParent(ctx, ctx.Doer, ctx.Org.Team)
	if err != nil {
		collabError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

// SetTeamParent previews (confirm false) or applies a parent change
func SetTeamParent(ctx *context.APIContext) {
	// swagger:operation PUT /teams/{id}/parent organization slithubSetTeamParent
	// ---
	// summary: Preview (confirm false) or apply (confirm true) a parent change of a team
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the team
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubTeamParentOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubTeamAccessChange"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubTeamParentOption](ctx)
	do := slithub_collab.PreviewParent
	if form.Confirm {
		do = slithub_collab.SetParent
	}
	res, err := do(ctx, ctx.Doer, ctx.Org.Team, form.ParentID)
	if err != nil {
		collabError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

// PromoteOwners adds the listed members to the Owners team, all or none
func PromoteOwners(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/owners organization slithubPromoteOwners
	// ---
	// summary: Promote organisation members to owner, all or none
	// consumes:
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
	//     "$ref": "#/definitions/SlithubPromoteOwnersOption"
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubPromoteOwnersOption](ctx)
	org := ctx.Org.Organization
	users := make([]*user_model.User, 0, len(form.Usernames))
	for _, n := range form.Usernames {
		u, err := user_model.GetUserByName(ctx, n)
		if err != nil {
			if user_model.IsErrUserNotExist(err) {
				ctx.APIError(http.StatusUnprocessableEntity, "org: rule member: "+n+" is not a member of "+org.Name)
			} else {
				ctx.APIErrorInternal(err)
			}
			return
		}
		users = append(users, u)
	}
	if err := slithub_collab.PromoteOwners(ctx, ctx.Doer, org, users); err != nil {
		collabError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// ListAllRepoRoles lists the all-repository roles of an organisation
func ListAllRepoRoles(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/all_repo_roles organization slithubListAllRepoRoles
	// ---
	// summary: List the all-repository roles of an organisation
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
	//     "$ref": "#/responses/SlithubAllRepoRoleList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	res, total, err := slithub_collab.ListAllRepoRoles(ctx, ctx.Doer, ctx.Org.Organization, opts)
	if err != nil {
		collabError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

// SetAllRepoRole gives a member a role on every repository of the organisation
func SetAllRepoRole(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/all_repo_roles/{username} organization slithubSetAllRepoRole
	// ---
	// summary: Give a member a role on every repository of the organisation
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
	// - name: username
	//   in: path
	//   description: username of the member
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubAllRepoRoleOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAllRepoRole"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	u, ok := pathUser(ctx)
	if !ok {
		return
	}
	form := web.GetForm[*api.SlithubAllRepoRoleOption](ctx)
	res, err := slithub_collab.SetAllRepoRole(ctx, ctx.Doer, ctx.Org.Organization, u, form.Permission)
	if err != nil {
		collabError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

// RemoveAllRepoRole removes a member's all-repository role
func RemoveAllRepoRole(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/all_repo_roles/{username} organization slithubRemoveAllRepoRole
	// ---
	// summary: Remove a member's all-repository role
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: username
	//   in: path
	//   description: username of the member
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	u, ok := pathUser(ctx)
	if !ok {
		return
	}
	if err := slithub_collab.RemoveAllRepoRole(ctx, ctx.Doer, ctx.Org.Organization, u); err != nil {
		collabError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// ListAccess lists every user with access to a repository and the source of that access
func ListAccess(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/access_list repository slithubListRepoAccess
	// ---
	// summary: List every user with access to a repository and the source of that access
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
	//     "$ref": "#/responses/SlithubAccessEntryList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	res, total, err := slithub_collab.AccessList(ctx, ctx.Doer, ctx.Repo.Repository, opts)
	if err != nil {
		collabError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}
