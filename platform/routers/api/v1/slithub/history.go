// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"time"

	git_model "gitea.dev/models/git"
	"gitea.dev/modules/git"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	pull_service "gitea.dev/services/pull"
	"gitea.dev/services/repository/files"
	slithub_history "gitea.dev/services/slithub/history"
)

// historyReadError answers the errors of the read routes of the history API.
func historyReadError(ctx *context.APIContext, err error) {
	var badSHA slithub_history.ErrBadSHA
	var missing slithub_history.ErrMissingRefs
	var tooLarge slithub_history.ErrRangeTooLarge
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.APIErrorNotFound()
	case errors.As(err, &badSHA), errors.As(err, &missing), errors.As(err, &tooLarge):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	default:
		ctx.APIErrorInternal(err)
	}
}

// fileWriteError answers the errors of cherry-pick and revert with the status the contents API gives the same error
// (it cannot call handleChangeRepoFilesError: that is unexported and routers/api/v1/repo imports this package).
func fileWriteError(ctx *context.APIContext, err error) {
	var rejected *git.ErrPushRejected
	var badSHA slithub_history.ErrBadSHA
	var conflict slithub_history.ErrConflict
	switch {
	case errors.As(err, &rejected):
		ctx.APIError(http.StatusForbidden, rejected.Message)
	case files.IsErrUserCannotCommit(err), pull_service.IsErrFilePathProtected(err):
		ctx.APIError(http.StatusForbidden, err.Error())
	case errors.As(err, &badSHA):
		ctx.APIError(http.StatusUnprocessableEntity, badSHA.Error())
	case errors.As(err, &conflict):
		ctx.APIError(http.StatusConflict, conflict.Error())
	case git_model.IsErrBranchAlreadyExists(err), files.IsErrFilenameInvalid(err), pull_service.IsErrSHADoesNotMatch(err),
		files.IsErrFilePathInvalid(err), files.IsErrRepoFileAlreadyExists(err),
		files.IsErrCommitIDDoesNotMatch(err), files.IsErrSHAOrCommitIDNotProvided(err):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, util.ErrNotExist):
		ctx.APIErrorNotFound()
	default:
		ctx.APIErrorInternal(err)
	}
}

// ListContributors lists the authors of the default branch's history
func ListContributors(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/contributors repository repoListContributors
	// ---
	// summary: List the authors of the default branch with their commit counts
	// description: The call takes no ref and never carries an e-mail address. While the statistics are generated it answers 202 with an empty list.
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
	//     "$ref": "#/responses/SlithubContributorList"
	//   "202":
	//     "$ref": "#/responses/SlithubContributorList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	list, err := slithub_history.Contributors(ctx, ctx.Cache, ctx.Repo.Permission, ctx.Repo.Repository)
	if errors.Is(err, slithub_history.ErrGenerating) {
		ctx.JSON(http.StatusAccepted, []*api.SlithubContributor{})
		return
	}
	if err != nil {
		historyReadError(ctx, err)
		return
	}
	opts := utils.GetListOptions(ctx)
	total := len(list)
	ctx.SetLinkHeader(int64(total), opts.PageSize)
	ctx.SetTotalCountHeader(int64(total))
	ctx.JSON(http.StatusOK, slithub_history.Page(list, opts.Page, opts.PageSize))
}

// GetChangelog returns the release notes of the change requests merged between two refs
func GetChangelog(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/changelog repository repoGetChangelog
	// ---
	// summary: Get the change requests merged between two refs as release notes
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
	// - name: from
	//   in: query
	//   description: the previous tag or commit
	//   type: string
	//   required: true
	// - name: to
	//   in: query
	//   description: the tag or commit the notes end at
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubChangelog"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	notes, err := slithub_history.Changelog(ctx, ctx.Repo.Permission, ctx.Repo.Repository, ctx.Repo.GitRepo, ctx.FormString("from"), ctx.FormString("to"))
	if err != nil {
		historyReadError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubChangelog{Notes: notes})
}

// GetBlame returns the blame of a file at a ref
func GetBlame(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/blame/{filepath} repository repoGetBlame
	// ---
	// summary: Get the blame of a text file, one range per block of lines with the same last commit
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
	// - name: filepath
	//   in: path
	//   description: path of the file, it should be "{ref}/{filepath}". If there is no ref could be inferred, it will be treated as the default branch
	//   type: string
	//   required: true
	// - name: ref
	//   in: query
	//   description: "The name of the commit/branch/tag. Default to the repository’s default branch"
	//   type: string
	//   required: false
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubBlame"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	entry, err := ctx.Repo.Commit.GetTreeEntryByPath(ctx, ctx.Repo.GitRepo, ctx.Repo.TreePath)
	if err != nil {
		if git.IsErrNotExist(err) {
			ctx.APIErrorNotFound()
		} else {
			ctx.APIErrorInternal(err)
		}
		return
	}
	if entry.IsDir() || entry.IsSubModule() {
		ctx.APIError(http.StatusUnprocessableEntity, "path is not a file")
		return
	}
	res, err := slithub_history.Blame(ctx, ctx.Repo.Permission, ctx.Repo.Repository, ctx.Repo.GitRepo, ctx.Repo.Commit, ctx.Repo.GetObjectFormat(), entry, ctx.Repo.TreePath)
	if err != nil {
		blameError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

// blameError answers the errors of the blame route; the refusals by design are 422 (R6), not a server fault.
func blameError(ctx *context.APIContext, err error) {
	switch {
	case errors.Is(err, util.ErrNotExist):
		ctx.APIErrorNotFound()
	case errors.Is(err, slithub_history.ErrNotText), errors.Is(err, slithub_history.ErrTooLarge),
		errors.Is(err, slithub_history.ErrTooManyLines), errors.Is(err, slithub_history.ErrBlameTimeout):
		ctx.APIError(http.StatusUnprocessableEntity, err.Error())
	default:
		ctx.APIErrorInternal(err)
	}
}

// cherryPick is the shared body of CherryPick and Revert; the route chain has run ReqChangeRepoFileOptionsAndCheck,
// which filled in the branch defaults of the bound options.
func cherryPick(ctx *context.APIContext, revert bool) {
	apiOpts := web.GetForm[*api.SlithubCherryPickOptions](ctx)
	common := apiOpts.GetFileOptions()
	if common.ForcePush {
		ctx.APIError(http.StatusUnprocessableEntity, "force_push is not supported for cherry-pick and revert")
		return
	}
	opts := &files.ApplyDiffPatchOptions{
		Message:   common.Message,
		OldBranch: common.BranchName,
		NewBranch: common.NewBranchName,
		Committer: &files.IdentityOptions{GitUserName: common.Committer.Name, GitUserEmail: common.Committer.Email},
		Author:    &files.IdentityOptions{GitUserName: common.Author.Name, GitUserEmail: common.Author.Email},
		Dates:     &files.CommitDateOptions{Author: common.Dates.Author, Committer: common.Dates.Committer},
		Signoff:   common.Signoff,
	}
	if opts.Dates.Author.IsZero() {
		opts.Dates.Author = time.Now()
	}
	if opts.Dates.Committer.IsZero() {
		opts.Dates.Committer = time.Now()
	}
	gitRepo, err := git.RepositoryFromRequestContextOrOpen(ctx, ctx.Repo.Repository)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	res, err := slithub_history.CherryPick(ctx, ctx.Doer, ctx.Repo.Permission, ctx.Repo.Repository, gitRepo, ctx.PathParam("sha"), revert, opts)
	if err != nil {
		fileWriteError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, res)
}

// CherryPick cherry-picks a commit onto a branch
func CherryPick(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/cherrypick/{sha} repository repoCherryPick
	// ---
	// summary: Cherry-pick a commit onto a branch
	// description: The commit is written like a contents API change, so permission, branch protection, push rules and the file size block apply. A commit that does not apply cleanly is refused with 409 and nothing is written.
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
	// - name: sha
	//   in: path
	//   description: ID of the commit to cherry-pick (4 to 64 hexadecimal characters)
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubCherryPickOptions"
	// responses:
	//   "201":
	//     "$ref": "#/responses/FileResponse"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "423":
	//     "$ref": "#/responses/repoArchivedError"
	cherryPick(ctx, false)
}

// Revert reverts a commit on a branch
func Revert(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/revert/{sha} repository repoRevert
	// ---
	// summary: Revert a commit on a branch
	// description: The revert is written like a contents API change, so permission, branch protection, push rules and the file size block apply. A commit that does not revert cleanly is refused with 409 and nothing is written.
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
	// - name: sha
	//   in: path
	//   description: ID of the commit to revert (4 to 64 hexadecimal characters)
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubCherryPickOptions"
	// responses:
	//   "201":
	//     "$ref": "#/responses/FileResponse"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	//   "423":
	//     "$ref": "#/responses/repoArchivedError"
	cherryPick(ctx, true)
}

// ListCommitComments lists the submitted change-request code comments made on a commit
func ListCommitComments(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/commits/{sha}/comments repository repoListCommitComments
	// ---
	// summary: List the change-request code comments made on a commit, oldest first
	// description: Comments of a pending review are left out. A caller without read access to change requests gets 404.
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
	// - name: sha
	//   in: path
	//   description: a short or full commit ID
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
	//     "$ref": "#/responses/PullReviewCommentList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	opts := utils.GetListOptions(ctx)
	list, total, err := slithub_history.CommitComments(ctx, ctx.Doer, ctx.Repo.Permission, ctx.Repo.Repository, ctx.Repo.GitRepo, ctx.PathParam("sha"), opts.Page, opts.PageSize)
	if err != nil {
		historyReadError(ctx, err)
		return
	}
	ctx.SetLinkHeader(int64(total), opts.PageSize)
	ctx.SetTotalCountHeader(int64(total))
	ctx.JSON(http.StatusOK, list)
}

// ListCommitDiscussions lists the code comments made on a commit, grouped by change request, path and line
func ListCommitDiscussions(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/commits/{sha}/discussions repository repoListCommitDiscussions
	// ---
	// summary: List the discussions on a commit, the code comments grouped by change request, path and line
	// description: A caller without read access to change requests gets 404.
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
	// - name: sha
	//   in: path
	//   description: a short or full commit ID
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
	//     "$ref": "#/responses/SlithubCommitDiscussionList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	opts := utils.GetListOptions(ctx)
	list, total, err := slithub_history.CommitDiscussions(ctx, ctx.Doer, ctx.Repo.Permission, ctx.Repo.Repository, ctx.Repo.GitRepo, ctx.PathParam("sha"), opts.Page, opts.PageSize)
	if err != nil {
		historyReadError(ctx, err)
		return
	}
	ctx.SetLinkHeader(int64(total), opts.PageSize)
	ctx.SetTotalCountHeader(int64(total))
	ctx.JSON(http.StatusOK, list)
}

// ListCommitPullRequests lists the change requests that contain a commit
func ListCommitPullRequests(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/commits/{sha}/pulls repository repoListCommitPullRequests
	// ---
	// summary: List the change requests that contain a commit
	// description: A caller without read access to change requests gets 404. The route .../commits/{sha}/pull, which answers the change request that merged a commit, is unchanged.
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
	// - name: sha
	//   in: path
	//   description: a short or full commit ID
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
	//     "$ref": "#/responses/PullRequestList"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	opts := utils.GetListOptions(ctx)
	list, total, err := slithub_history.CommitPullRequests(ctx, ctx.Doer, ctx.Repo.Permission, ctx.Repo.Repository, ctx.Repo.GitRepo, ctx.PathParam("sha"), opts.Page, opts.PageSize)
	if err != nil {
		historyReadError(ctx, err)
		return
	}
	ctx.SetLinkHeader(int64(total), opts.PageSize)
	ctx.SetTotalCountHeader(int64(total))
	ctx.JSON(http.StatusOK, list)
}
