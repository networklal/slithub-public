// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	slithub_defaultbranch "gitea.dev/services/slithub/defaultbranch"
)

// GetMyDefaultBranch answers the signed-in user's default branch setting.
func GetMyDefaultBranch(ctx *context.APIContext) {
	// swagger:operation GET /user/default_branch user slithubGetMyDefaultBranch
	// ---
	// summary: Get your default branch name for new repositories
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubDefaultBranch"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	writeMyDefaultBranch(ctx)
}

// SetMyDefaultBranch stores the signed-in user's default branch name.
func SetMyDefaultBranch(ctx *context.APIContext) {
	// swagger:operation PUT /user/default_branch user slithubSetMyDefaultBranch
	// ---
	// summary: Set your default branch name for new repositories; an empty value removes it
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubDefaultBranchOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubDefaultBranch"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "409":
	//     "$ref": "#/responses/error"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubDefaultBranchOption](ctx)
	if err := slithub_defaultbranch.SetUserValue(ctx, ctx.Doer, form.Value); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	writeMyDefaultBranch(ctx)
}

func writeMyDefaultBranch(ctx *context.APIContext) {
	value, err := slithub_defaultbranch.UserValue(ctx, ctx.Doer.ID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	effective, enforced, err := slithub_defaultbranch.For(ctx, ctx.Doer)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubDefaultBranch{Value: value, Enforced: enforced, Effective: effective})
}
