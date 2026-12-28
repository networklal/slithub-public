// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	model "gitea.dev/models/slithub/repovisibility"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	slithub_repovisibility "gitea.dev/services/slithub/repovisibility"
)

// GetRepoVisibility returns the visibility level of a repository.
func GetRepoVisibility(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/visibility repository slithubGetRepoVisibility
	// ---
	// summary: Get the visibility level of a repository
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRepoVisibility"
	//   "404":
	//     "$ref": "#/responses/notFound"
	view, err := slithub_repovisibility.View(ctx, ctx.Repo.Repository)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, view)
}

// SetRepoVisibility changes the visibility level of a repository.
func SetRepoVisibility(ctx *context.APIContext) {
	// swagger:operation PUT /repos/{owner}/{repo}/visibility repository slithubSetRepoVisibility
	// ---
	// summary: Change the visibility level of a repository
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubRepoVisibilityOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRepoVisibility"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubRepoVisibilityOption](ctx)
	if err := slithub_repovisibility.Change(ctx, ctx.Doer, ctx.Repo.Repository, model.Level(form.Visibility)); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	GetRepoVisibility(ctx)
}
