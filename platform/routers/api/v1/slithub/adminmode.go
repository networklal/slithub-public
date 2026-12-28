// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	slithub_adminmode "gitea.dev/services/slithub/adminmode"
)

func isSiteAdmin(ctx *context.APIContext) bool {
	if is, _ := ctx.Data[slithub_adminmode.DataSiteAdmin].(bool); is {
		return true
	}
	ctx.APIError(http.StatusForbidden, "admin_mode: rule administrators: administrator mode is for site administrators")
	return false
}

// GetMyAdminMode returns the administrator mode of the authenticated administrator
func GetMyAdminMode(ctx *context.APIContext) {
	// swagger:operation GET /user/admin_mode user userGetAdminMode
	// ---
	// summary: Get the administrator mode of the authenticated site administrator
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAdminMode"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	if !isSiteAdmin(ctx) {
		return
	}
	on, err := slithub_adminmode_model.ModeEnabled(ctx, ctx.Doer.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, api.SlithubAdminMode{Enabled: on})
}

// SetMyAdminMode turns the administrator mode of the authenticated administrator on or off
func SetMyAdminMode(ctx *context.APIContext) {
	// swagger:operation PUT /user/admin_mode user userSetAdminMode
	// ---
	// summary: Turn the administrator mode of the authenticated site administrator on or off
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubAdminModeOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAdminMode"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	if !isSiteAdmin(ctx) {
		return
	}
	opt := web.GetForm[*api.SlithubAdminModeOption](ctx)
	if opt.Enabled == nil {
		ctx.APIError(http.StatusUnprocessableEntity, "admin_mode: rule enabled: enabled is required")
		return
	}
	if err := slithub_adminmode.SetMode(ctx, ctx.Doer, *opt.Enabled, slithub_adminmode.MayLeave(ctx.Base)); err != nil {
		var e *slithub_adminmode.Error
		if errors.As(err, &e) {
			ctx.APIError(e.Status, e.Error())
			return
		}
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, api.SlithubAdminMode{Enabled: *opt.Enabled})
}
