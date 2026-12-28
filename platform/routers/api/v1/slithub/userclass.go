// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	slithub_userclass "gitea.dev/services/slithub/userclass"
)

func respondUserClass(ctx *context.APIContext) {
	class, bySource, err := slithub_userclass_model.Class(ctx, ctx.ContextUser)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubUserClass{Username: ctx.ContextUser.Name, Class: class, ExternalBySource: bySource})
}

// AdminGetUserClass returns the class of a user
func AdminGetUserClass(ctx *context.APIContext) {
	// swagger:operation GET /admin/users/{username}/class admin adminGetUserClass
	// ---
	// summary: Get the class of a user (internal, external or auditor)
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the user
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubUserClass"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	respondUserClass(ctx)
}

// AdminSetUserClass sets the class of a user
func AdminSetUserClass(ctx *context.APIContext) {
	// swagger:operation PUT /admin/users/{username}/class admin adminSetUserClass
	// ---
	// summary: Set the class of a user (internal, external or auditor)
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the user
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubSetUserClassOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubUserClass"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubSetUserClassOption](ctx)
	if err := slithub_userclass.SetClass(ctx, ctx.Doer, ctx.ContextUser, form.Class); err != nil {
		switch {
		case errors.Is(err, util.ErrPermissionDenied):
			ctx.APIError(http.StatusForbidden, err.Error())
		case errors.Is(err, util.ErrInvalidArgument):
			ctx.APIError(http.StatusUnprocessableEntity, err.Error())
		default:
			ctx.APIErrorInternal(err)
		}
		return
	}
	respondUserClass(ctx)
}
