// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/services/context"
	slithub_token "gitea.dev/services/slithub/token"
)

// RequireAdminTwoFactorForOthers applies the administrator two-factor guard when the doer manages another user's
// tokens; the owner passes untouched (contract S15 section 4).
func RequireAdminTwoFactorForOthers(ctx *context.APIContext) {
	if ctx.Doer != nil && ctx.ContextUser != nil && ctx.Doer.ID != ctx.ContextUser.ID {
		AdminTwoFactorOK(ctx)
	}
}

// RotateAccessToken gives an access token a new secret in place
func RotateAccessToken(ctx *context.APIContext) {
	// swagger:operation POST /users/{username}/tokens/{id}/rotate user userRotateAccessToken
	// ---
	// summary: Rotate an access token; the old value stops working, name, scopes, owner and expiry stay
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the token owner
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: ID of the token
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "201":
	//     "$ref": "#/responses/AccessToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	t, err := slithub_token.Rotate(ctx, ctx.Doer, ctx.ContextUser.ID, ctx.PathParamInt64("id"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusCreated, &api.AccessToken{
		ID:             t.ID,
		Name:           t.Name,
		Token:          t.Token,
		TokenLastEight: t.TokenLastEight,
		Scopes:         t.Scope.StringSlice(),
	})
}
