// Copyright 2015 The Gogs Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package admin

import (
	"net/http" // slithub: BR-MIG-04-001

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/repo"
	"gitea.dev/services/context"
	slithub_placeholder "gitea.dev/services/slithub/placeholder" // slithub: BR-MIG-04-001
)

// CreateRepo api for creating a repository
func CreateRepo(ctx *context.APIContext) {
	// swagger:operation POST /admin/users/{username}/repos admin adminCreateRepo
	// ---
	// summary: Create a repository on behalf of a user
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the user who will own the created repository
	//   type: string
	//   required: true
	// - name: repository
	//   in: body
	//   required: true
	//   schema: { "$ref": "#/definitions/CreateRepoOption" }
	// responses:
	//   "201":
	//     "$ref": "#/responses/Repository"
	//   "400":
	//     "$ref": "#/responses/error"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/error"
	//   "422":
	//     "$ref": "#/responses/validationError"

	if err := slithub_placeholder.RefuseAccountEdit(ctx.ContextUser); err != nil { // slithub: BR-MIG-04-001
		ctx.APIError(http.StatusUnprocessableEntity, err.Error()) // slithub: BR-MIG-04-001
		return                                                    // slithub: BR-MIG-04-001
	} // slithub: BR-MIG-04-001
	form := web.GetForm[*api.CreateRepoOption](ctx)

	repo.CreateUserRepo(ctx, ctx.ContextUser, *form)
}
