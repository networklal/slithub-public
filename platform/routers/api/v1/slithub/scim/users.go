// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/services/context"
	slithub_scim "gitea.dev/services/slithub/scim"
)

// ListUsers lists provisioned users (018 #2).
func ListUsers(ctx *context.APIContext) {
	// swagger:operation GET /scim/v2/Users scim scimListUsers
	// ---
	// summary: List SCIM users
	// produces:
	// - application/scim+json
	// parameters:
	// - name: filter
	//   in: query
	//   description: userName, externalId or emails.value eq "value"
	//   type: string
	// - name: startIndex
	//   in: query
	//   description: 1-based index of the first result
	//   type: integer
	// - name: count
	//   in: query
	//   description: page size, capped by scim.page_max
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSCIMListResponse"
	//   "400":
	//     "$ref": "#/responses/SlithubSCIMError"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	start, count := paging(ctx)
	out, err := slithub_scim.ListUsers(ctx, ctx.Doer, ctx.FormString("filter"), start, count)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	respond(ctx, http.StatusOK, out)
}

// CreateUser provisions a user (015 #1, 016 #1, #2).
func CreateUser(ctx *context.APIContext) {
	// swagger:operation POST /scim/v2/Users scim scimCreateUser
	// ---
	// summary: Provision a SCIM user, or link an existing account by e-mail
	// consumes:
	// - application/scim+json
	// produces:
	// - application/scim+json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSCIMUser"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubSCIMUser"
	//   "400":
	//     "$ref": "#/responses/SlithubSCIMError"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "409":
	//     "$ref": "#/responses/SlithubSCIMError"
	in := &api.SlithubSCIMUser{}
	if !readBody(ctx, in) {
		return
	}
	out, _, err := slithub_scim.CreateUser(ctx, ctx.Doer, in)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	ctx.Resp.Header().Set("Location", out.Meta.Location)
	respond(ctx, http.StatusCreated, out)
}

// GetUser returns one provisioned user.
func GetUser(ctx *context.APIContext) {
	// swagger:operation GET /scim/v2/Users/{id} scim scimGetUser
	// ---
	// summary: Get a SCIM user
	// produces:
	// - application/scim+json
	// parameters:
	// - name: id
	//   in: path
	//   description: user ID
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSCIMUser"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/SlithubSCIMError"
	id, ok := idParam(ctx)
	if !ok {
		return
	}
	out, err := slithub_scim.GetUser(ctx, ctx.Doer, id)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	respond(ctx, http.StatusOK, out)
}

// ReplaceUser replaces a provisioned user (015 #2, #3, 017 #3).
func ReplaceUser(ctx *context.APIContext) {
	// swagger:operation PUT /scim/v2/Users/{id} scim scimReplaceUser
	// ---
	// summary: Replace a SCIM user; active false deprovisions, active true reinstates
	// consumes:
	// - application/scim+json
	// produces:
	// - application/scim+json
	// parameters:
	// - name: id
	//   in: path
	//   description: user ID
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSCIMUser"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSCIMUser"
	//   "400":
	//     "$ref": "#/responses/SlithubSCIMError"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/SlithubSCIMError"
	//   "409":
	//     "$ref": "#/responses/SlithubSCIMError"
	id, ok := idParam(ctx)
	if !ok {
		return
	}
	in := &api.SlithubSCIMUser{}
	if !readBody(ctx, in) {
		return
	}
	out, err := slithub_scim.ReplaceUser(ctx, ctx.Doer, id, in)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	respond(ctx, http.StatusOK, out)
}

// PatchUser patches a provisioned user (015 #2, #3, 017 #3).
func PatchUser(ctx *context.APIContext) {
	// swagger:operation PATCH /scim/v2/Users/{id} scim scimPatchUser
	// ---
	// summary: Patch a SCIM user; active false deprovisions, active true reinstates
	// consumes:
	// - application/scim+json
	// produces:
	// - application/scim+json
	// parameters:
	// - name: id
	//   in: path
	//   description: user ID
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSCIMPatchRequest"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSCIMUser"
	//   "400":
	//     "$ref": "#/responses/SlithubSCIMError"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/SlithubSCIMError"
	//   "409":
	//     "$ref": "#/responses/SlithubSCIMError"
	id, ok := idParam(ctx)
	if !ok {
		return
	}
	in := &api.SlithubSCIMPatchRequest{}
	if !readBody(ctx, in) {
		return
	}
	out, err := slithub_scim.UpdateUser(ctx, ctx.Doer, id, in.Operations)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	respond(ctx, http.StatusOK, out)
}

// DeleteUser deprovisions a user; the account stays (015 #3, 017 #1, #2).
func DeleteUser(ctx *context.APIContext) {
	// swagger:operation DELETE /scim/v2/Users/{id} scim scimDeleteUser
	// ---
	// summary: Deprovision a SCIM user (blocks the account, never deletes it)
	// produces:
	// - application/scim+json
	// parameters:
	// - name: id
	//   in: path
	//   description: user ID
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/SlithubSCIMError"
	id, ok := idParam(ctx)
	if !ok {
		return
	}
	if err := slithub_scim.Deprovision(ctx, ctx.Doer, id); err != nil {
		respondErr(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
