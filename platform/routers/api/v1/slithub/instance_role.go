// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	org_model "gitea.dev/models/organization"
	slithub_role_model "gitea.dev/models/slithub/role"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/services/context"
	slithub_instowner "gitea.dev/services/slithub/instowner"
	slithub_role "gitea.dev/services/slithub/role"
)

// instance-scope roles, the instance-owner mark and owner continuity (contract S37 sections 4 and 5,
// BR-IAM-04-009, BR-IAM-04-017)

func instanceRole(ctx *context.APIContext, assign bool) {
	ref, ok := pathRoleRef(ctx)
	if !ok {
		return
	}
	var err error
	if assign {
		err = slithub_role.AssignInstance(ctx, ctx.Doer, ref, ctx.PathParam("username"))
	} else {
		err = slithub_role.UnassignInstance(ctx, ctx.Doer, ref, ctx.PathParam("username"))
	}
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// AdminAssignInstanceRole gives a user an instance-scope role or the instance-owner mark
func AdminAssignInstanceRole(ctx *context.APIContext) {
	// swagger:operation PUT /admin/roles/{role}/users/{username} admin slithubAdminAssignInstanceRole
	// ---
	// summary: Give a user the instance-scope security manager role, a custom instance role based on it, or the instance owner mark (owner)
	// produces:
	// - application/json
	// parameters:
	// - name: role
	//   in: path
	//   description: security_manager, owner, or the ID of a custom instance role based on security_manager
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
	instanceRole(ctx, true)
}

// AdminUnassignInstanceRole removes an instance-scope role or the instance-owner mark of a user
func AdminUnassignInstanceRole(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/roles/{role}/users/{username} admin slithubAdminUnassignInstanceRole
	// ---
	// summary: Remove an instance-scope role or the instance owner mark of a user
	// produces:
	// - application/json
	// parameters:
	// - name: role
	//   in: path
	//   description: security_manager, owner, or the ID of a custom instance role based on security_manager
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
	instanceRole(ctx, false)
}

// AdminOrgOwnerContinuity adds an owner to an organisation that has none
func AdminOrgOwnerContinuity(ctx *context.APIContext) {
	// swagger:operation PUT /admin/orgs/{org}/owners/{username} admin slithubAdminOrgOwnerContinuity
	// ---
	// summary: Add an owner to an organization whose Owners team has no member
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
	//   description: user name of the new owner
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
	//   "422":
	//     "$ref": "#/responses/validationError"
	org, err := org_model.GetOrgByName(ctx, ctx.PathParam("org"))
	if err != nil {
		if org_model.IsErrOrgNotExist(err) {
			ctx.APIErrorNotFound("organization not found")
		} else {
			ctx.APIErrorInternal(err)
		}
		return
	}
	u, err := user_model.GetUserByName(ctx, ctx.PathParam("username"))
	if err != nil {
		if user_model.IsErrUserNotExist(err) {
			ctx.APIErrorNotFound("user not found")
		} else {
			ctx.APIErrorInternal(err)
		}
		return
	}
	if err := slithub_instowner.AddOwner(ctx, ctx.Doer, org, u); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// RefuseInstanceOwnerSudo answers 403 when a marked instance owner asks for sudo, which would bypass the barrier
// on organisation content (017); true when it wrote.
func RefuseInstanceOwnerSudo(ctx *context.APIContext) bool {
	if !ctx.IsSigned || !ctx.Doer.IsAdmin {
		return false
	}
	marked, err := slithub_role_model.HasMark(ctx, ctx.Doer.ID)
	if err != nil {
		log.Error("slithub sudo: mark of %d: %v", ctx.Doer.ID, err)
	}
	if err != nil || marked {
		ctx.APIError(http.StatusForbidden, "sudo: rule instance_owner: an instance owner does not act as another user")
		return true
	}
	return false
}
