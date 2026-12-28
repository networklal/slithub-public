// slithub: BR-REPO-03-040
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub // slithub: BR-REPO-03-040

import (
	"errors"
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	slithub_branches "gitea.dev/services/slithub/branches"
)

// DeleteMergedBranches deletes the branches merged into the default branch, protected ones excepted
func DeleteMergedBranches(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/branches/delete_merged repository repoDeleteMergedBranches
	// ---
	// summary: Delete all branches merged into the default branch
	// description: Branches matched by a protection rule, the default branch and the default target branch of change requests stay. The call answers with the names it deleted.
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
	//     "$ref": "#/responses/SlithubDeletedBranches"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "423":
	//     "$ref": "#/responses/repoArchivedError"
	if ctx.Repo.Repository.IsEmpty { // slithub: BR-REPO-03-040
		ctx.APIError(http.StatusNotFound, "Git Repository is empty.") // slithub: BR-REPO-03-040
		return                                                        // slithub: BR-REPO-03-040
	} // slithub: BR-REPO-03-040
	if ctx.Repo.Repository.IsMirror { // slithub: BR-REPO-03-040
		ctx.APIError(http.StatusForbidden, "Git Repository is a mirror.") // slithub: BR-REPO-03-040
		return                                                            // slithub: BR-REPO-03-040
	} // slithub: BR-REPO-03-040
	deleted, err := slithub_branches.DeleteMerged(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.GitRepo)
	if err != nil {
		if errors.Is(err, util.ErrPermissionDenied) {
			ctx.APIError(http.StatusForbidden, err.Error())
			return
		}
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, api.SlithubDeletedBranches{Deleted: deleted})
}
