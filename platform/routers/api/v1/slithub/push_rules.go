// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	"gitea.dev/services/context"
	slithub_pushrule "gitea.dev/services/slithub/pushrule"
)

// GetPushRules returns the push rules that apply to a repository
func GetPushRules(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/push_rules repository repoGetPushRules
	// ---
	// summary: Get the push rules that apply to pushes into a repository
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
	//     "$ref": "#/responses/SlithubPushRules"
	//   "404":
	//     "$ref": "#/responses/notFound"
	res, err := slithub_pushrule.Get(ctx, ctx.Doer, ctx.Repo.Repository)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

// DeletePushRules removes every push rule stored on a repository
func DeletePushRules(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/push_rules repository repoDeletePushRules
	// ---
	// summary: Remove every push rule stored on a repository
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
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	if err := slithub_pushrule.Delete(ctx, ctx.Doer, ctx.Repo.Repository); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
