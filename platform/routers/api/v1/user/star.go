// Copyright 2016 The Gogs Authors. All rights reserved.
// Copyright 2020 The Gitea Authors.
// SPDX-License-Identifier: MIT

package user

import (
	"errors"
	"net/http"

	"gitea.dev/models/db" // slithub: BR-REPO-01-027
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	"gitea.dev/services/convert"
)

// getStarredRepos returns the repos that the user with the specified userID has
// starred
func getStarredRepos(ctx *context.APIContext, user *user_model.User, private bool) ([]*api.Repository, *repo_model.StarredReposOptions, error) { // slithub: BR-REPO-01-027
	opts := &repo_model.StarredReposOptions{
		ListOptions:    utils.GetListOptions(ctx),
		StarrerID:      user.ID,
		IncludePrivate: private,
		Actor:          user,
	}
	opts.ApplyPublicOnly(ctx.PublicOnly)

	starredRepos, err := repo_model.GetStarredRepos(ctx, opts)
	if err != nil {
		return nil, nil, err // slithub: BR-REPO-01-027
	}

	repos := make([]*api.Repository, 0, len(starredRepos))
	for _, starred := range starredRepos {
		permission, err := access_model.GetIndividualUserRepoPermission(ctx, starred, user)
		if err != nil {
			return nil, nil, err // slithub: BR-REPO-01-027
		}
		if !permission.HasAnyUnitAccessOrPublicAccess() {
			continue
		}
		repos = append(repos, convert.ToRepo(ctx, starred, permission))
	}
	return repos, opts, nil // slithub: BR-REPO-01-027
}

// GetStarredRepos returns the repos that the given user has starred
func GetStarredRepos(ctx *context.APIContext) {
	// swagger:operation GET /users/{username}/starred user userListStarred
	// ---
	// summary: The repos that the given user has starred
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: username of the user whose starred repos are to be listed
	//   type: string
	//   required: true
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
	//     "$ref": "#/responses/RepositoryList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "403":
	//     "$ref": "#/responses/forbidden"

	private := ctx.ContextUser.ID == ctx.Doer.ID
	repos, opts, err := getStarredRepos(ctx, ctx.ContextUser, private) // slithub: BR-REPO-01-027
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}

	total, err := db.Count[repo_model.Repository](ctx, opts) // slithub: BR-REPO-01-027: counted with the list's own options, so it matches what the list shows
	if err != nil {                                          // slithub: BR-REPO-01-027
		ctx.APIErrorInternal(err) // slithub: BR-REPO-01-027
		return                    // slithub: BR-REPO-01-027
	} // slithub: BR-REPO-01-027
	ctx.SetLinkHeader(total, utils.GetListOptions(ctx).PageSize) // slithub: BR-REPO-01-027
	ctx.SetTotalCountHeader(total)                               // slithub: BR-REPO-01-027
	ctx.JSON(http.StatusOK, &repos)
}

// GetMyStarredRepos returns the repos that the authenticated user has starred
func GetMyStarredRepos(ctx *context.APIContext) {
	// swagger:operation GET /user/starred user userCurrentListStarred
	// ---
	// summary: The repos that the authenticated user has starred
	// parameters:
	// - name: page
	//   in: query
	//   description: page number of results to return (1-based)
	//   type: integer
	// - name: limit
	//   in: query
	//   description: page size of results
	//   type: integer
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/RepositoryList"
	//   "403":
	//     "$ref": "#/responses/forbidden"

	repos, opts, err := getStarredRepos(ctx, ctx.Doer, true) // slithub: BR-REPO-01-027
	if err != nil {
		ctx.APIErrorInternal(err)
		return // slithub: BR-REPO-01-027
	}

	total, err := db.Count[repo_model.Repository](ctx, opts) // slithub: BR-REPO-01-027: counted with the list's own options, so it matches what the list shows
	if err != nil {                                          // slithub: BR-REPO-01-027
		ctx.APIErrorInternal(err) // slithub: BR-REPO-01-027
		return                    // slithub: BR-REPO-01-027
	} // slithub: BR-REPO-01-027
	ctx.SetLinkHeader(total, utils.GetListOptions(ctx).PageSize) // slithub: BR-REPO-01-027
	ctx.SetTotalCountHeader(total)                               // slithub: BR-REPO-01-027
	ctx.JSON(http.StatusOK, &repos)
}

// IsStarring returns whether the authenticated is starring the repo
func IsStarring(ctx *context.APIContext) {
	// swagger:operation GET /user/starred/{owner}/{repo} user userCurrentCheckStarring
	// ---
	// summary: Whether the authenticated is starring the repo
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
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "403":
	//     "$ref": "#/responses/forbidden"

	if repo_model.IsStaring(ctx, ctx.Doer.ID, ctx.Repo.Repository.ID) {
		ctx.Status(http.StatusNoContent)
	} else {
		ctx.APIErrorNotFound()
	}
}

// Star the repo specified in the APIContext, as the authenticated user
func Star(ctx *context.APIContext) {
	// swagger:operation PUT /user/starred/{owner}/{repo} user userCurrentPutStar
	// ---
	// summary: Star the given repo
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo to star
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo to star
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"

	err := repo_model.StarRepo(ctx, ctx.Doer, ctx.Repo.Repository, true)
	if err != nil {
		if errors.Is(err, user_model.ErrBlockedUser) {
			ctx.APIError(http.StatusForbidden, err.Error())
		} else {
			ctx.APIErrorInternal(err)
		}
		return
	}
	ctx.Status(http.StatusNoContent)
}

// Unstar the repo specified in the APIContext, as the authenticated user
func Unstar(ctx *context.APIContext) {
	// swagger:operation DELETE /user/starred/{owner}/{repo} user userCurrentDeleteStar
	// ---
	// summary: Unstar the given repo
	// parameters:
	// - name: owner
	//   in: path
	//   description: owner of the repo to unstar
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   description: name of the repo to unstar
	//   type: string
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "403":
	//     "$ref": "#/responses/forbidden"

	err := repo_model.StarRepo(ctx, ctx.Doer, ctx.Repo.Repository, false)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
