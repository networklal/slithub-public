// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	slithub_lfspolicy "gitea.dev/services/slithub/lfspolicy"
)

func respondUserLFS(ctx *context.APIContext) {
	enabled, err := slithub_lfspolicy.UserEnabled(ctx, ctx.ContextUser)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubUserLFS{Enabled: enabled})
}

// AdminGetUserLFS returns the Git LFS switch of a user
func AdminGetUserLFS(ctx *context.APIContext) {
	// swagger:operation GET /admin/users/{username}/lfs admin adminGetUserLFS
	// ---
	// summary: Get whether Git LFS is on for the repositories a user owns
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
	//     "$ref": "#/responses/SlithubUserLFS"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	respondUserLFS(ctx)
}

// AdminSetUserLFS turns Git LFS on or off for the repositories a user owns
func AdminSetUserLFS(ctx *context.APIContext) {
	// swagger:operation PUT /admin/users/{username}/lfs admin adminSetUserLFS
	// ---
	// summary: Turn Git LFS on or off for all repositories a user owns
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
	//     "$ref": "#/definitions/SlithubUserLFSOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubUserLFS"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubUserLFSOption](ctx)
	if form.Enabled == nil {
		ctx.APIError(http.StatusUnprocessableEntity, "enabled: rule required: true or false")
		return
	}
	if err := slithub_lfspolicy.SetUser(ctx, ctx.Doer, ctx.ContextUser, *form.Enabled); err != nil {
		switch {
		case errors.Is(err, util.ErrPermissionDenied):
			ctx.APIError(http.StatusForbidden, err.Error())
		case errors.Is(err, util.ErrUnprocessableContent):
			ctx.APIError(http.StatusUnprocessableEntity, err.Error())
		default:
			ctx.APIErrorInternal(err)
		}
		return
	}
	respondUserLFS(ctx)
}
