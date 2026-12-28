// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	admin_model "gitea.dev/models/admin"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/context"
	"gitea.dev/services/convert"
	slithub_importer "gitea.dev/services/slithub/importer"
)

// RespondImportStarted answers 201 for the import that was just queued for owner/name.
func RespondImportStarted(ctx *context.APIContext, owner *user_model.User, name, importKey string) {
	repo, err := repo_model.GetRepositoryByName(ctx, owner.ID, name)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	status, err := slithub_importer.Status(ctx, ctx.Doer, repo.ID, true, ctx.Locale)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusCreated, api.SlithubImportStarted{
		Repository:      convert.ToRepo(ctx, repo, access_model.Permission{AccessMode: perm.AccessModeAdmin}),
		MigrationStatus: status,
		ImportSource:    importKey,
	})
}

// RespondImportFinished answers 201 for a pull mirror, which is complete and has no task.
func RespondImportFinished(ctx *context.APIContext, repo *api.Repository, importKey string) {
	ctx.JSON(http.StatusCreated, api.SlithubImportStarted{Repository: repo, MigrationStatus: slithub_importer.Finished(), ImportSource: importKey})
}

// GetRepoImport reports the state of the import of a repository.
func GetRepoImport(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/import repository slithubGetRepoImport
	// ---
	// summary: Get the state of the import of a repository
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
	//     "$ref": "#/responses/SlithubImportStatus"
	//   "404":
	//     "$ref": "#/responses/notFound"
	status, err := slithub_importer.Status(ctx, ctx.Doer, ctx.Repo.Repository.ID, ctx.Repo.Permission.IsAdmin(), ctx.Locale)
	if admin_model.IsErrTaskDoesNotExist(err) {
		ctx.APIError(http.StatusNotFound, "no import for this repository")
		return
	}
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, status)
}
