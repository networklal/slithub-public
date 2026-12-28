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
	slithub_signin "gitea.dev/services/slithub/signin"
)

func signinError(ctx *context.APIContext, err error) {
	switch {
	case errors.Is(err, slithub_signin.ErrNotLocked), errors.Is(err, slithub_signin.ErrNothingToRestore):
		ctx.APIError(http.StatusConflict, err.Error())
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.APIError(http.StatusForbidden, err.Error())
	case errors.Is(err, util.ErrNotExist):
		ctx.APIError(http.StatusNotFound, err.Error())
	case errors.Is(err, util.ErrInvalidArgument):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	default:
		ctx.APIErrorInternal(err)
	}
}

// AdminUnlockUser unlocks an account locked after failed sign-in attempts
func AdminUnlockUser(ctx *context.APIContext) {
	// swagger:operation POST /admin/users/{username}/unlock admin adminUnlockUser
	// ---
	// summary: Unlock an account locked after failed sign-in attempts
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the user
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
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	if err := slithub_signin.Unlock(ctx, ctx.Doer, ctx.ContextUser); err != nil {
		signinError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// AdminRestoreAccess removes every second factor and the sign-in lock of a user
func AdminRestoreAccess(ctx *context.APIContext) {
	// swagger:operation POST /admin/users/{username}/restore_access admin adminRestoreUserAccess
	// ---
	// summary: Restore access for a user who lost every second factor, removing every second factor and the sign-in lock
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the user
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
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	restored, err := slithub_signin.RestoreAccess(ctx, ctx.Doer, ctx.ContextUser)
	if err == nil && !restored {
		err = slithub_signin.ErrNothingToRestore
	}
	if err != nil {
		signinError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// AdminReleaseEmail releases an e-mail address from an account
func AdminReleaseEmail(ctx *context.APIContext) {
	// swagger:operation POST /admin/users/{username}/emails/release admin adminReleaseUserEmail
	// ---
	// summary: Release an e-mail address from an account so another account can take it
	// consumes:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the user
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubReleaseEmailOption"
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubReleaseEmailOption](ctx)
	if err := slithub_signin.ReleaseEmail(ctx, ctx.Doer, ctx.ContextUser, form.Email); err != nil {
		signinError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
