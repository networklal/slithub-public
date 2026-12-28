// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	slithub_oauthtoken "gitea.dev/services/slithub/oauthtoken"
)

// GetOAuthAppScopes returns the scope list of an OAuth application the doer manages
func GetOAuthAppScopes(ctx *context.APIContext) {
	// swagger:operation GET /user/applications/oauth2/{id}/scopes user userGetOAuth2ApplicationScopes
	// ---
	// summary: Get the scope list of an OAuth2 application; an empty list means no restriction
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: application ID
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubOAuthScopes"
	//   "404":
	//     "$ref": "#/responses/notFound"
	scopes, err := slithub_oauthtoken.GetAppScopes(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubOAuthScopes{Scopes: scopes})
}

// SetOAuthAppScopes replaces the scope list of an OAuth application the doer manages
func SetOAuthAppScopes(ctx *context.APIContext) {
	// swagger:operation PUT /user/applications/oauth2/{id}/scopes user userSetOAuth2ApplicationScopes
	// ---
	// summary: Set the scopes an OAuth2 application may request; an empty list removes the restriction
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: application ID
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubOAuthScopes"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubOAuthScopes"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	adminOnly, err := slithub_oauthtoken.ManagedAsAdminOnly(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	if adminOnly && !AdminTwoFactorOK(ctx) {
		return
	}
	form := web.GetForm[*api.SlithubOAuthScopes](ctx)
	scopes, err := slithub_oauthtoken.SetAppScopes(ctx, ctx.Doer, ctx.PathParamInt64("id"), form.Scopes)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubOAuthScopes{Scopes: scopes})
}
