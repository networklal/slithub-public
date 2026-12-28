// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/services/context"
	"gitea.dev/services/slithub/housekeeping"
)

// RepoHousekeeping starts git gc on the repository of the request in the background
func RepoHousekeeping(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/housekeeping repository slithubRepoHousekeeping
	// ---
	// summary: Start housekeeping (git gc) of a repository in the background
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
	//   "202":
	//     "$ref": "#/responses/empty"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	if err := housekeeping.Start(ctx, ctx.Doer, ctx.Repo.Repository); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusAccepted)
}
