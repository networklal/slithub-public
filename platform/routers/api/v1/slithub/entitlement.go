// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/modules/setting"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_entitlement "gitea.dev/services/slithub/entitlement"
)

// ListFeatures lists the entitlement catalog of the instance (GET /api/v1/features, BR-PLANS-01-001, -019).
func ListFeatures(ctx *context.APIContext) {
	// swagger:operation GET /features miscellaneous listFeatures
	// ---
	// summary: List every feature of the instance; every entry is enabled for every caller
	// produces:
	// - application/json
	// parameters:
	// - name: page
	//   in: query
	//   description: page number of results to return (1-based)
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results; without it the whole catalog is returned
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubFeatureList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	list, err := slithub_entitlement.List(ctx.Doer)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	opts := utils.GetListOptions(ctx)
	total := len(list)
	if ctx.FormString("limit") == "" {
		// shortcut: the catalog is a bounded list declared in code, so a request without limit gets all of it (A-25)
		opts.PageSize = max(total, 1)
	}
	start := min(max(opts.Page-1, 0)*opts.PageSize, total)
	end := min(start+opts.PageSize, total)
	ctx.SetLinkHeader(int64(total), opts.PageSize)
	ctx.SetTotalCountHeader(int64(total))
	ctx.JSON(http.StatusOK, list[start:end])
}

// RefuseAnonymousFeatures answers an anonymous GET /api/v1/features with 401 "token is required"
// (contract S23 section 4 refusals) before the REQUIRE_SIGNIN_VIEW guard of the API answers 403.
// It reports whether it wrote the response.
func RefuseAnonymousFeatures(ctx *context.APIContext) bool {
	if ctx.IsSigned || ctx.Req.URL.Path != setting.AppSubURL+"/api/v1/features" {
		return false
	}
	ctx.APIError(http.StatusUnauthorized, "token is required")
	return true
}
