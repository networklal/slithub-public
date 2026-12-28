// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_policy "gitea.dev/services/slithub/policy"
)

var gitHookFields = []string{"content", "mode"}

func writePage[T any](ctx *context.APIContext, list []T, total int64, err error) {
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	opts := utils.GetListOptions(ctx)
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, list)
}

// ListGitHooks lists the global Git hooks
func ListGitHooks(ctx *context.APIContext) {
	// swagger:operation GET /admin/git_hooks admin adminListGitHooks
	// ---
	// summary: List the global Git hooks, sorted by type then name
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
	//     "$ref": "#/responses/SlithubGitHookList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	list, total, err := slithub_policy.ListGitHooks(ctx, ctx.Doer, utils.GetListOptions(ctx))
	writePage(ctx, list, total, err)
}

// GetGitHook returns one global Git hook
func GetGitHook(ctx *context.APIContext) {
	// swagger:operation GET /admin/git_hooks/{type}/{name} admin adminGetGitHook
	// ---
	// summary: Get a global Git hook
	// produces:
	// - application/json
	// parameters:
	// - name: type
	//   in: path
	//   description: pre-receive, update or post-receive
	//   type: string
	//   required: true
	// - name: name
	//   in: path
	//   description: hook name
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubGitHook"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	h, err := slithub_policy.GetGitHook(ctx, ctx.Doer, ctx.PathParam("type"), ctx.PathParam("name"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, h)
}

// PutGitHook creates or replaces a global Git hook
func PutGitHook(ctx *context.APIContext) {
	// swagger:operation PUT /admin/git_hooks/{type}/{name} admin adminPutGitHook
	// ---
	// summary: Create or replace a global Git hook
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: type
	//   in: path
	//   description: pre-receive, update or post-receive
	//   type: string
	//   required: true
	// - name: name
	//   in: path
	//   description: hook name
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubGitHookOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubGitHook"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	if ctx.Doer == nil || !ctx.Doer.IsAdmin {
		ctx.APIError(http.StatusForbidden, "user should be the site admin")
		return
	}
	var opt api.SlithubGitHookOption
	if !decodeStrict(ctx, &opt, gitHookFields, "", nil) {
		return
	}
	h, err := slithub_policy.PutGitHook(ctx, ctx.Doer, ctx.PathParam("type"), ctx.PathParam("name"), opt.Content, opt.Mode)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, h)
}

// DeleteGitHook removes a global Git hook
func DeleteGitHook(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/git_hooks/{type}/{name} admin adminDeleteGitHook
	// ---
	// summary: Delete a global Git hook
	// parameters:
	// - name: type
	//   in: path
	//   description: pre-receive, update or post-receive
	//   type: string
	//   required: true
	// - name: name
	//   in: path
	//   description: hook name
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	writeNoContent(ctx, slithub_policy.DeleteGitHook(ctx, ctx.Doer, ctx.PathParam("type"), ctx.PathParam("name")))
}

// ListCustomIntegrations lists repositories whose integrations differ from the default webhooks
func ListCustomIntegrations(ctx *context.APIContext) {
	// swagger:operation GET /admin/integrations/custom admin adminListCustomIntegrations
	// ---
	// summary: List repositories whose integration settings differ from the defaults, newest first
	// produces:
	// - application/json
	// parameters:
	// - name: type
	//   in: query
	//   description: only integrations of this type
	//   type: string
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
	//     "$ref": "#/responses/SlithubCustomIntegrationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	list, total, err := slithub_policy.ListCustomIntegrations(ctx, ctx.Doer, ctx.FormString("type"), utils.GetListOptions(ctx))
	writePage(ctx, list, total, err)
}
