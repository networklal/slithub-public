// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/modules/util"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_signin "gitea.dev/services/slithub/signin"
)

// ListMySessions lists the authenticated user's web sessions
func ListMySessions(ctx *context.APIContext) {
	// swagger:operation GET /user/sessions user userListSessions
	// ---
	// summary: List the authenticated user's active web sessions, newest first
	// produces:
	// - application/json
	// parameters:
	// - name: page
	//   in: query
	//   description: page number of results to return (1-based)
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSessionList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	listOpts := utils.GetListOptions(ctx)
	list, total, err := slithub_signin.ListSessions(ctx, ctx.Doer, 0, listOpts)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.SetLinkHeader(total, listOpts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, list)
}

// RevokeMySession revokes one of the authenticated user's web sessions
func RevokeMySession(ctx *context.APIContext) {
	// swagger:operation DELETE /user/sessions/{id} user userRevokeSession
	// ---
	// summary: Revoke one of the authenticated user's web sessions and its remember-me token
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the session
	//   type: integer
	//   format: int64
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
	err := slithub_signin.RevokeSession(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.APIErrorNotFound()
	case err != nil:
		ctx.APIErrorInternal(err)
	default:
		ctx.Status(http.StatusNoContent)
	}
}

// RevokeUserSessions revokes every web session of a user
func RevokeUserSessions(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/users/{username}/sessions admin adminRevokeUserSessions
	// ---
	// summary: Revoke every web session and remember-me token of a user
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
	_, err := slithub_signin.RevokeUserSessions(ctx, ctx.Doer, ctx.ContextUser)
	switch {
	case errors.Is(err, util.ErrPermissionDenied):
		ctx.APIError(http.StatusForbidden, err.Error())
	case err != nil:
		ctx.APIErrorInternal(err)
	default:
		ctx.Status(http.StatusNoContent)
	}
}
