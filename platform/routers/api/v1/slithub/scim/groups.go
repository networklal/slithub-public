// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package scim

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/services/context"
	slithub_scim "gitea.dev/services/slithub/scim"
)

// ListGroups lists linked teams (018 #2).
func ListGroups(ctx *context.APIContext) {
	// swagger:operation GET /scim/v2/Groups scim scimListGroups
	// ---
	// summary: List SCIM groups (linked teams)
	// produces:
	// - application/scim+json
	// parameters:
	// - name: filter
	//   in: query
	//   description: displayName or externalId eq "value"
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
	out, err := slithub_scim.ListGroups(ctx, ctx.Doer, ctx.FormString("filter"), start, count)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	respond(ctx, http.StatusOK, out)
}

// CreateGroup links an existing team <org>/<team> (018 #2).
func CreateGroup(ctx *context.APIContext) {
	// swagger:operation POST /scim/v2/Groups scim scimCreateGroup
	// ---
	// summary: Link an existing team named <org>/<team> and add its members
	// consumes:
	// - application/scim+json
	// produces:
	// - application/scim+json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSCIMGroup"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubSCIMGroup"
	//   "400":
	//     "$ref": "#/responses/SlithubSCIMError"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "409":
	//     "$ref": "#/responses/SlithubSCIMError"
	in := &api.SlithubSCIMGroup{}
	if !readBody(ctx, in) {
		return
	}
	out, err := slithub_scim.CreateGroup(ctx, ctx.Doer, in)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	ctx.Resp.Header().Set("Location", out.Meta.Location)
	respond(ctx, http.StatusCreated, out)
}

// GetGroup returns one linked team.
func GetGroup(ctx *context.APIContext) {
	// swagger:operation GET /scim/v2/Groups/{id} scim scimGetGroup
	// ---
	// summary: Get a SCIM group
	// produces:
	// - application/scim+json
	// parameters:
	// - name: id
	//   in: path
	//   description: team ID
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSCIMGroup"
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
	out, err := slithub_scim.GetGroup(ctx, ctx.Doer, id)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	respond(ctx, http.StatusOK, out)
}

// ReplaceGroup replaces the members of a linked team.
func ReplaceGroup(ctx *context.APIContext) {
	// swagger:operation PUT /scim/v2/Groups/{id} scim scimReplaceGroup
	// ---
	// summary: Replace the members of a SCIM group
	// consumes:
	// - application/scim+json
	// produces:
	// - application/scim+json
	// parameters:
	// - name: id
	//   in: path
	//   description: team ID
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSCIMGroup"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSCIMGroup"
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
	in := &api.SlithubSCIMGroup{}
	if !readBody(ctx, in) {
		return
	}
	out, err := slithub_scim.ReplaceGroup(ctx, ctx.Doer, id, in)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	respond(ctx, http.StatusOK, out)
}

// PatchGroup adds, removes or replaces members of a linked team.
func PatchGroup(ctx *context.APIContext) {
	// swagger:operation PATCH /scim/v2/Groups/{id} scim scimPatchGroup
	// ---
	// summary: Patch the members of a SCIM group
	// consumes:
	// - application/scim+json
	// produces:
	// - application/scim+json
	// parameters:
	// - name: id
	//   in: path
	//   description: team ID
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubSCIMPatchRequest"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSCIMGroup"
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
	out, err := slithub_scim.PatchGroup(ctx, ctx.Doer, id, in.Operations)
	if err != nil {
		respondErr(ctx, err)
		return
	}
	respond(ctx, http.StatusOK, out)
}

// DeleteGroup unlinks a team; the team and its members stay.
func DeleteGroup(ctx *context.APIContext) {
	// swagger:operation DELETE /scim/v2/Groups/{id} scim scimDeleteGroup
	// ---
	// summary: Unlink a SCIM group (the team and its members stay)
	// produces:
	// - application/scim+json
	// parameters:
	// - name: id
	//   in: path
	//   description: team ID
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
	if err := slithub_scim.DeleteGroup(ctx, ctx.Doer, id); err != nil {
		respondErr(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
