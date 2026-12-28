// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	gocontext "context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"gitea.dev/models/db"
	perm_model "gitea.dev/models/perm"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	repo_service "gitea.dev/services/repository"
	slithub_outside "gitea.dev/services/slithub/outside"
	slithub_role "gitea.dev/services/slithub/role"
)

// roles API (contract S29 sections 4 and 5, BR-IAM-04-001, BR-IAM-04-013)

func orgRoleScope(ctx *context.APIContext) slithub_role.Scope {
	return slithub_role.OrgScope(ctx.Org.Organization.ID)
}

func repoRoleScope(ctx *context.APIContext) slithub_role.Scope {
	return slithub_role.RepoScope(ctx.Repo.Repository)
}

func adminRoleScope(*context.APIContext) slithub_role.Scope { return slithub_role.InstanceScope() }

func listRoles(ctx *context.APIContext, s slithub_role.Scope) {
	all, err := slithub_role.ListRoles(ctx, s)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	opts := utils.GetListOptions(ctx)
	total := len(all)
	skip, take := opts.GetSkipTake()
	page := all[min(skip, total):min(skip+take, total)]
	ctx.SetLinkHeader(int64(total), opts.PageSize)
	ctx.SetTotalCountHeader(int64(total))
	ctx.JSON(http.StatusOK, page)
}

func createRole(ctx *context.APIContext, s slithub_role.Scope) {
	form := web.GetForm[*api.SlithubCreateRoleOption](ctx)
	r, err := slithub_role.CreateRole(ctx, ctx.Doer, s, slithub_role.CreateOptions{Name: form.Name, BaseRole: form.BaseRole, Permissions: form.Permissions})
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusCreated, slithub_role.ToAPI(r))
}

// editRoleID reads the {role} or {id} segment of an edit route: a custom role ID; a predefined key is read-only.
func editRoleID(ctx *context.APIContext, param string) (int64, bool) {
	v := ctx.PathParam(param)
	if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
		return id, true
	}
	if ref, ok := slithub_role.ParseRef(v); ok && ref.Key != "" {
		ctx.APIErrorAuto(slithub_role.PredefinedReadOnly())
	} else {
		ctx.APIErrorNotFound("role not found")
	}
	return 0, false
}

func editRole(ctx *context.APIContext, s slithub_role.Scope, param string) {
	id, ok := editRoleID(ctx, param)
	if !ok {
		return
	}
	form := web.GetForm[*api.SlithubEditRoleOption](ctx)
	r, err := slithub_role.UpdateRole(ctx, ctx.Doer, s, id, slithub_role.EditOptions{Name: form.Name, BaseRole: form.BaseRole, Permissions: form.Permissions})
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_role.ToAPI(r))
}

func deleteRole(ctx *context.APIContext, s slithub_role.Scope, param string) {
	id, ok := editRoleID(ctx, param)
	if !ok {
		return
	}
	if err := slithub_role.DeleteRole(ctx, ctx.Doer, s, id); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func pathRoleRef(ctx *context.APIContext) (slithub_role.RoleRef, bool) {
	ref, ok := slithub_role.ParseRef(ctx.PathParam("role"))
	if !ok {
		ctx.APIErrorNotFound("role not found")
	}
	return ref, ok
}

func assignRole(ctx *context.APIContext, s slithub_role.Scope, team, assign bool) {
	ref, ok := pathRoleRef(ctx)
	if !ok {
		return
	}
	name := ctx.PathParam("assignee") // repository routes: {username} is the owner segment there
	if name == "" {
		name = ctx.PathParam("username")
	}
	p := slithub_role.Principal{Type: "user", Name: name}
	if team {
		p = slithub_role.Principal{Type: "team", TeamID: ctx.PathParamInt64("teamid")}
	}
	var err error
	if assign {
		err = slithub_role.Assign(ctx, ctx.Doer, s, p, ref)
	} else {
		err = slithub_role.Unassign(ctx, ctx.Doer, s, p, ref)
	}
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// canonicalUpstreamMode maps the predefined keys whose rows equal an upstream mode to that mode (ParseRoleKey aliases).
var canonicalUpstreamMode = map[string]api.RepoWritePermission{
	slithub_role_model.KeyReporter:  api.RepoWritePermissionRead,
	slithub_role_model.KeyDeveloper: api.RepoWritePermissionWrite,
	slithub_role_model.KeyOwner:     api.RepoWritePermissionAdmin,
}

// CollaboratorRole runs before the upstream collaborator PUT (001 #1): read, write, admin or no permission clear
// the user's role row and pass on; the six other predefined roles are stored here and answer 204.
func CollaboratorRole(ctx *context.APIContext) {
	form := web.GetForm[*api.AddCollaboratorOption](ctx)
	perm, roleKey := "", ""
	if form.Permission != nil {
		perm = strings.ToLower(strings.TrimSpace(string(*form.Permission)))
		// X13-41 (A-145 item 4): the permission is parsed by ParseRoleKey, as on the organisation-role and invitation
		// APIs. X12a item 10 (S29 line 16): the canonical keys reporter, developer and owner are the upstream modes read,
		// write and admin; the form is rewritten so the upstream handler that follows parses the same mode.
		if key, ok := slithub_role_model.ParseRoleKey(perm); ok {
			if alias, up := canonicalUpstreamMode[key]; up {
				perm = string(alias)
				*form.Permission = alias
			} else {
				roleKey = key
			}
		}
	}
	u, err := user_model.GetUserByName(ctx, ctx.PathParam("collaborator"))
	if err != nil {
		if !user_model.IsErrUserNotExist(err) {
			ctx.APIErrorInternal(err)
		}
		return // upstream answers the unknown user
	}
	switch perm {
	case "", string(api.RepoWritePermissionRead), string(api.RepoWritePermissionWrite), string(api.RepoWritePermissionAdmin):
		if !u.IsActive {
			return // upstream refuses the inactive account
		}
		p := perm_model.AccessModeWrite
		if form.Permission != nil {
			p = perm_model.ParseAccessMode(string(*form.Permission), perm_model.AccessModeRead, perm_model.AccessModeWrite, perm_model.AccessModeAdmin)
		}
		upstream := func(c gocontext.Context) error { return repo_service.AddOrUpdateCollaborator(c, ctx.Repo.Repository, u, p) }
		_, removed, err := slithub_role.ClearCollaboratorRole(ctx, ctx.Doer, ctx.Repo.Repository, u, upstream)
		switch {
		case errors.Is(err, user_model.ErrBlockedUser):
			ctx.APIError(http.StatusForbidden, err.Error())
		case err != nil:
			ctx.APIErrorAuto(err)
		case removed:
			ctx.Status(http.StatusNoContent)
		}
		return
	}
	if roleKey != "" {
		if err := slithub_role.SetCollaboratorRole(ctx, ctx.Doer, ctx.Repo.Repository, u, roleKey, 0); err != nil {
			ctx.APIErrorAuto(err)
			return
		}
		ctx.Status(http.StatusNoContent)
		return
	}
	ctx.APIError(http.StatusUnprocessableEntity, "permission: rule enum: one of read, write, admin, reporter, developer, owner, minimal, guest, planner, triage, security_manager, maintain")
}

// CollaboratorRoleClear runs before the upstream collaborator DELETE: it removes the role row and answers 204 itself
// for a role-only assignee.
func CollaboratorRoleClear(ctx *context.APIContext) {
	u, err := user_model.GetUserByName(ctx, ctx.PathParam("collaborator"))
	if err != nil {
		if !user_model.IsErrUserNotExist(err) {
			ctx.APIErrorInternal(err)
		}
		return
	}
	if err := slithub_outside.SnapshotCollaborator(ctx, ctx.Repo.Repository, u); err != nil { // contract S32 4.7
		ctx.APIErrorInternal(err)
		return
	}
	upstream := func(c gocontext.Context) error { return repo_service.DeleteCollaboration(c, ctx.Repo.Repository, u) }
	_, removed, err := slithub_role.ClearCollaboratorRole(ctx, ctx.Doer, ctx.Repo.Repository, u, upstream)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	if removed {
		ctx.Status(http.StatusNoContent)
	}
}

// ReqDeployTokenManager admits repository administrators, site administrators and holders of a role with
// manage_deploy_tokens to POST /repos/{owner}/{repo}/keys/tokens (013 #2).
func ReqDeployTokenManager(ctx *context.APIContext) {
	ok, err := slithub_role.MayManageDeployTokens(ctx, ctx.Doer, ctx.Repo.Repository)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	if !ok {
		ctx.APIError(http.StatusForbidden, "user should be a repository administrator or hold a role with manage_deploy_tokens")
	}
}

// ListOrgRoles lists the predefined and custom roles visible here
func ListOrgRoles(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/roles organization slithubListOrgRoles
	// ---
	// summary: List the predefined and custom roles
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
	//     "$ref": "#/responses/SlithubRoleList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listRoles(ctx, orgRoleScope(ctx))
}

// CreateOrgRole defines a custom role
func CreateOrgRole(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/roles organization slithubCreateOrgRole
	// ---
	// summary: Create a custom role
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
	//     "$ref": "#/definitions/SlithubCreateRoleOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubRole"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createRole(ctx, orgRoleScope(ctx))
}

// EditOrgRole changes a custom role
func EditOrgRole(ctx *context.APIContext) {
	// swagger:operation PATCH /orgs/{org}/roles/{role} organization slithubEditOrgRole
	// ---
	// summary: Change a custom role
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubEditRoleOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRole"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	editRole(ctx, orgRoleScope(ctx), "role")
}

// DeleteOrgRole deletes a custom role and its assignments
func DeleteOrgRole(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/roles/{role} organization slithubDeleteOrgRole
	// ---
	// summary: Delete a custom role
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	deleteRole(ctx, orgRoleScope(ctx), "role")
}

// AssignOrgRoleUser assigns a role to a user
func AssignOrgRoleUser(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/roles/{role}/users/{username} organization slithubAssignOrgRoleUser
	// ---
	// summary: Assign a role to a user
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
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
	assignRole(ctx, orgRoleScope(ctx), false, true)
}

// UnassignOrgRoleUser removes a role of a user
func UnassignOrgRoleUser(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/roles/{role}/users/{username} organization slithubUnassignOrgRoleUser
	// ---
	// summary: Remove a role of a user
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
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
	assignRole(ctx, orgRoleScope(ctx), false, false)
}

// AssignOrgRoleTeam assigns a role to a team
func AssignOrgRoleTeam(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/roles/{role}/teams/{teamid} organization slithubAssignOrgRoleTeam
	// ---
	// summary: Assign a role to a team
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: teamid
	//   in: path
	//   description: team ID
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
	//   "422":
	//     "$ref": "#/responses/validationError"
	assignRole(ctx, orgRoleScope(ctx), true, true)
}

// UnassignOrgRoleTeam removes a role of a team
func UnassignOrgRoleTeam(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/roles/{role}/teams/{teamid} organization slithubUnassignOrgRoleTeam
	// ---
	// summary: Remove a role of a team
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: teamid
	//   in: path
	//   description: team ID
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
	assignRole(ctx, orgRoleScope(ctx), true, false)
}

// ListRepoRoles lists the predefined and custom roles visible here
func ListRepoRoles(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/roles repository slithubListRepoRoles
	// ---
	// summary: List the predefined and custom roles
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
	//     "$ref": "#/responses/SlithubRoleList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listRoles(ctx, repoRoleScope(ctx))
}

// CreateRepoRole defines a custom role
func CreateRepoRole(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/roles repository slithubCreateRepoRole
	// ---
	// summary: Create a custom role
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
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateRoleOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubRole"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createRole(ctx, repoRoleScope(ctx))
}

// EditRepoRole changes a custom role
func EditRepoRole(ctx *context.APIContext) {
	// swagger:operation PATCH /repos/{owner}/{repo}/roles/{role} repository slithubEditRepoRole
	// ---
	// summary: Change a custom role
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubEditRoleOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRole"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	editRole(ctx, repoRoleScope(ctx), "role")
}

// DeleteRepoRole deletes a custom role and its assignments
func DeleteRepoRole(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/roles/{role} repository slithubDeleteRepoRole
	// ---
	// summary: Delete a custom role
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	deleteRole(ctx, repoRoleScope(ctx), "role")
}

// AssignRepoRoleUser assigns a role to a user
func AssignRepoRoleUser(ctx *context.APIContext) {
	// swagger:operation PUT /repos/{owner}/{repo}/roles/{role}/users/{assignee} repository slithubAssignRepoRoleUser
	// ---
	// summary: Assign a role to a user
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: assignee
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
	assignRole(ctx, repoRoleScope(ctx), false, true)
}

// UnassignRepoRoleUser removes a role of a user
func UnassignRepoRoleUser(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/roles/{role}/users/{assignee} repository slithubUnassignRepoRoleUser
	// ---
	// summary: Remove a role of a user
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: assignee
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
	assignRole(ctx, repoRoleScope(ctx), false, false)
}

// AssignRepoRoleTeam assigns a role to a team
func AssignRepoRoleTeam(ctx *context.APIContext) {
	// swagger:operation PUT /repos/{owner}/{repo}/roles/{role}/teams/{teamid} repository slithubAssignRepoRoleTeam
	// ---
	// summary: Assign a role to a team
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: teamid
	//   in: path
	//   description: team ID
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
	//   "422":
	//     "$ref": "#/responses/validationError"
	assignRole(ctx, repoRoleScope(ctx), true, true)
}

// UnassignRepoRoleTeam removes a role of a team
func UnassignRepoRoleTeam(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/roles/{role}/teams/{teamid} repository slithubUnassignRepoRoleTeam
	// ---
	// summary: Remove a role of a team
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: teamid
	//   in: path
	//   description: team ID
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
	assignRole(ctx, repoRoleScope(ctx), true, false)
}

// AdminListRoles lists the predefined and instance roles
func AdminListRoles(ctx *context.APIContext) {
	// swagger:operation GET /admin/roles admin slithubAdminListRoles
	// ---
	// summary: List the predefined and instance roles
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
	//     "$ref": "#/responses/SlithubRoleList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	listRoles(ctx, adminRoleScope(ctx))
}

// AdminCreateRole defines an instance role
func AdminCreateRole(ctx *context.APIContext) {
	// swagger:operation POST /admin/roles admin slithubAdminCreateRole
	// ---
	// summary: Create an instance role
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateRoleOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubRole"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createRole(ctx, adminRoleScope(ctx))
}

// AdminEditRole changes an instance role
func AdminEditRole(ctx *context.APIContext) {
	// swagger:operation PATCH /admin/roles/{id} admin slithubAdminEditRole
	// ---
	// summary: Change an instance role
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: custom role ID
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubEditRoleOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRole"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	editRole(ctx, adminRoleScope(ctx), "id")
}

// AdminDeleteRole deletes an instance role and its assignments
func AdminDeleteRole(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/roles/{id} admin slithubAdminDeleteRole
	// ---
	// summary: Delete an instance role
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: custom role ID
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
	deleteRole(ctx, adminRoleScope(ctx), "id")
}

// role assignments, invited and directory groups (contract S32 sections 4.1 to 4.4, BR-IAM-04-016)

func getRole(ctx *context.APIContext, s slithub_role.Scope, param string) {
	ref, ok := slithub_role.ParseRef(ctx.PathParam(param))
	if !ok {
		ctx.APIErrorNotFound("role not found")
		return
	}
	r, err := slithub_role.GetRole(ctx, s, ref)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, r)
}

func listAssignments(ctx *context.APIContext, s slithub_role.Scope, param string) {
	ref, ok := slithub_role.ParseRef(ctx.PathParam(param))
	if !ok {
		ctx.APIErrorNotFound("role not found")
		return
	}
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_role.ListRoleAssignments(ctx, ctx.Doer, s, ref, opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, rows)
}

func groupRole(ctx *context.APIContext, s slithub_role.Scope, assign bool) {
	ref, ok := pathRoleRef(ctx)
	if !ok {
		return
	}
	p := slithub_role.Principal{Type: slithub_role_model.PrincipalGroup, GroupID: ctx.PathParamInt64("group_id")}
	var err error
	if assign {
		err = slithub_role.Assign(ctx, ctx.Doer, s, p, ref)
	} else {
		err = slithub_role.Unassign(ctx, ctx.Doer, s, p, ref)
	}
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func assignDirGroup(ctx *context.APIContext, s slithub_role.Scope) {
	ref, ok := pathRoleRef(ctx)
	if !ok {
		return
	}
	form := web.GetForm[*api.SlithubDirectoryGroupOption](ctx)
	if _, err := slithub_role.AssignDirGroup(ctx, ctx.Doer, s, form.Source, form.Group, ref); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	rows, _, err := slithub_role.ListRoleAssignments(ctx, ctx.Doer, s, ref, db.ListOptions{})
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	for _, r := range rows {
		if r.PrincipalType == slithub_role_model.PrincipalDirGroup && strings.HasSuffix(strings.ToLower(r.Principal), ":"+strings.ToLower(strings.TrimSpace(form.Group))) &&
			r.TargetType == s.Kind && r.TargetID == s.ID {
			ctx.JSON(http.StatusCreated, r)
			return
		}
	}
	ctx.Status(http.StatusCreated)
}

func unassignDirGroup(ctx *context.APIContext, s slithub_role.Scope) {
	ref, ok := pathRoleRef(ctx)
	if !ok {
		return
	}
	p := slithub_role.Principal{Type: slithub_role_model.PrincipalDirGroup, DirGroupID: ctx.PathParamInt64("dirgroup_id")}
	if err := slithub_role.Unassign(ctx, ctx.Doer, s, p, ref); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// GetOrgRole returns one role visible here
func GetOrgRole(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/roles/{role} organization slithubGetOrgRole
	// ---
	// summary: Get one predefined or custom role
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRole"
	//   "404":
	//     "$ref": "#/responses/notFound"
	getRole(ctx, orgRoleScope(ctx), "role")
}

// ListOrgRoleAssignments lists every assignment of a role
func ListOrgRoleAssignments(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/roles/{role}/assignments organization slithubListOrgRoleAssignments
	// ---
	// summary: List every assignment of a role in the organization and its repositories
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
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
	//     "$ref": "#/responses/SlithubRoleAssignmentList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listAssignments(ctx, orgRoleScope(ctx), "role")
}

// AssignOrgRoleGroup assigns a role to an invited group
func AssignOrgRoleGroup(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/roles/{role}/groups/{group_id} organization slithubAssignOrgRoleGroup
	// ---
	// summary: Assign a role to an invited group
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: group_id
	//   in: path
	//   description: ID of the receiving group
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
	//   "422":
	//     "$ref": "#/responses/validationError"
	groupRole(ctx, orgRoleScope(ctx), true)
}

// UnassignOrgRoleGroup removes a role of an invited group
func UnassignOrgRoleGroup(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/roles/{role}/groups/{group_id} organization slithubUnassignOrgRoleGroup
	// ---
	// summary: Remove a role of an invited group
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: group_id
	//   in: path
	//   description: ID of the receiving group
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
	groupRole(ctx, orgRoleScope(ctx), false)
}

// AssignOrgRoleDirGroup maps a directory group to a role
func AssignOrgRoleDirGroup(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/roles/{role}/directory_groups organization slithubAssignOrgRoleDirGroup
	// ---
	// summary: Map a directory group of an LDAP or SAML source to a role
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubDirectoryGroupOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubRoleAssignment"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	assignDirGroup(ctx, orgRoleScope(ctx))
}

// UnassignOrgRoleDirGroup removes the role of a directory group
func UnassignOrgRoleDirGroup(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/roles/{role}/directory_groups/{dirgroup_id} organization slithubUnassignOrgRoleDirGroup
	// ---
	// summary: Remove the role of a directory group
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: dirgroup_id
	//   in: path
	//   description: ID of the directory group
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
	unassignDirGroup(ctx, orgRoleScope(ctx))
}

func unassignAll(ctx *context.APIContext, p slithub_role.Principal) {
	if err := slithub_role.UnassignAll(ctx, ctx.Doer, ctx.Org.Organization.ID, p); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// UnassignAllOrgUser removes every role of a user in the organization
func UnassignAllOrgUser(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/role_assignments/users/{username} organization slithubUnassignAllOrgUser
	// ---
	// summary: Remove every role of a user in the organization and its repositories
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
	unassignAll(ctx, slithub_role.Principal{Type: slithub_role_model.PrincipalUser, Name: ctx.PathParam("username")})
}

// UnassignAllOrgTeam removes every role of a team in the organization
func UnassignAllOrgTeam(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/role_assignments/teams/{teamid} organization slithubUnassignAllOrgTeam
	// ---
	// summary: Remove every role of a team in the organization and its repositories
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: teamid
	//   in: path
	//   description: team ID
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
	unassignAll(ctx, slithub_role.Principal{Type: slithub_role_model.PrincipalTeam, TeamID: ctx.PathParamInt64("teamid")})
}

// GetRepoRole returns one role visible here
func GetRepoRole(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/roles/{role} repository slithubGetRepoRole
	// ---
	// summary: Get one predefined or custom role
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRole"
	//   "404":
	//     "$ref": "#/responses/notFound"
	getRole(ctx, repoRoleScope(ctx), "role")
}

// ListRepoRoleAssignments lists every assignment of a role on the repository
func ListRepoRoleAssignments(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/roles/{role}/assignments repository slithubListRepoRoleAssignments
	// ---
	// summary: List every assignment of a role on the repository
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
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
	//     "$ref": "#/responses/SlithubRoleAssignmentList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listAssignments(ctx, repoRoleScope(ctx), "role")
}

// AssignRepoRoleGroup assigns a role to an invited group
func AssignRepoRoleGroup(ctx *context.APIContext) {
	// swagger:operation PUT /repos/{owner}/{repo}/roles/{role}/groups/{group_id} repository slithubAssignRepoRoleGroup
	// ---
	// summary: Assign a role to an invited group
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: group_id
	//   in: path
	//   description: ID of the receiving group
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
	//   "422":
	//     "$ref": "#/responses/validationError"
	groupRole(ctx, repoRoleScope(ctx), true)
}

// UnassignRepoRoleGroup removes a role of an invited group
func UnassignRepoRoleGroup(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/roles/{role}/groups/{group_id} repository slithubUnassignRepoRoleGroup
	// ---
	// summary: Remove a role of an invited group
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: group_id
	//   in: path
	//   description: ID of the receiving group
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
	groupRole(ctx, repoRoleScope(ctx), false)
}

// AssignRepoRoleDirGroup maps a directory group to a role on the repository
func AssignRepoRoleDirGroup(ctx *context.APIContext) {
	// swagger:operation PUT /repos/{owner}/{repo}/roles/{role}/directory_groups repository slithubAssignRepoRoleDirGroup
	// ---
	// summary: Map a directory group of an LDAP or SAML source to a role on the repository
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubDirectoryGroupOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubRoleAssignment"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	assignDirGroup(ctx, repoRoleScope(ctx))
}

// UnassignRepoRoleDirGroup removes the role of a directory group on the repository
func UnassignRepoRoleDirGroup(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/roles/{role}/directory_groups/{dirgroup_id} repository slithubUnassignRepoRoleDirGroup
	// ---
	// summary: Remove the role of a directory group on the repository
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
	// - name: role
	//   in: path
	//   description: predefined role key or custom role ID
	//   type: string
	//   required: true
	// - name: dirgroup_id
	//   in: path
	//   description: ID of the directory group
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
	unassignDirGroup(ctx, repoRoleScope(ctx))
}

// AdminGetRole returns one predefined or instance role
func AdminGetRole(ctx *context.APIContext) {
	// swagger:operation GET /admin/roles/{id} admin slithubAdminGetRole
	// ---
	// summary: Get one predefined or instance role
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: predefined role key or instance role ID
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRole"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	getRole(ctx, adminRoleScope(ctx), "id")
}

// AdminListRoleAssignments lists every assignment of an instance role
func AdminListRoleAssignments(ctx *context.APIContext) {
	// swagger:operation GET /admin/roles/{id}/assignments admin slithubAdminListRoleAssignments
	// ---
	// summary: List every assignment of an instance role
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: instance role ID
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
	//     "$ref": "#/responses/SlithubRoleAssignmentList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listAssignments(ctx, adminRoleScope(ctx), "id")
}

// AdminDeleteRoleAssignment removes one assignment of an instance role
func AdminDeleteRoleAssignment(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/roles/{id}/assignments/{assignment_id} admin slithubAdminDeleteRoleAssignment
	// ---
	// summary: Remove one assignment of an instance role
	// parameters:
	// - name: id
	//   in: path
	//   description: instance role ID
	//   type: string
	//   required: true
	// - name: assignment_id
	//   in: path
	//   description: ID of the assignment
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
	ref, ok := slithub_role.ParseRef(ctx.PathParam("id")) // X13-26: an assignment of another role is not found
	if !ok {
		ctx.APIErrorNotFound("role not found")
		return
	}
	if err := slithub_role.UnassignByID(ctx, ctx.Doer, adminRoleScope(ctx), ref, ctx.PathParamInt64("assignment_id")); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
