// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	"gitea.dev/services/convert"
	slithub_repodeletion "gitea.dev/services/slithub/repodeletion"
	"gitea.dev/services/slithub/repopolicy"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"
	slithub_userclass_readonly "gitea.dev/services/slithub/userclass/readonly"
)

// writeRepoDeletions answers a page of pending repository deletions with X-Total-Count and Link.
func writeRepoDeletions(ctx *context.APIContext, rows []*slithub_repodeletion_model.RepoDeletion, total int64, pageSize int) {
	res := make([]*api.SlithubRepoDeletion, 0, len(rows))
	for _, d := range rows {
		r, err := slithub_repodeletion.ToAPI(ctx, d)
		if err != nil {
			ctx.APIErrorInternal(err)
			return
		}
		res = append(res, r)
	}
	ctx.SetLinkHeader(total, pageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

// RestoreRepo restores a repository pending deletion
func RestoreRepo(ctx *context.APIContext) {
	// swagger:operation POST /repo_deletions/{id}/restore repository slithubRestoreRepo
	// ---
	// summary: Restore a repository pending deletion
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the repository
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/Repository"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/error"
	id := ctx.PathParamInt64("id")
	d, refused := refuseRestoreTarget(ctx, id)
	if refused {
		return
	}
	restoreWith(ctx, func() (*repo_model.Repository, error) { return slithub_repodeletion.RestoreRow(ctx, ctx.Doer, d) })
}

// notPendingRestore answers the concealed refusal of a restore by ID: 404 with rule not_pending and the numeric ID only, as
// the service's notPending does (contract W18-REPO01a), never the name or due date.
func notPendingRestore(ctx *context.APIContext, id int64) {
	ctx.APIErrorAuto(util.NewNotExistErrorf("repository: rule not_pending: repository %d is not pending deletion", id))
}

// refuseRestoreTarget applies to the restore by ID the refusals repoAssignment applies to the restore by name: token
// target, delegation, the address and SSO gate of the owner (H12) and the auditor read-only rule. It runs after the owner
// check and answers true after writing the response whenever the restore must not go on: a target that is missing, not
// pending or not owned ends with the concealed 404 here, so no second lookup can restore what these checks refused.
func refuseRestoreTarget(ctx *context.APIContext, id int64) (*slithub_repodeletion_model.RepoDeletion, bool) {
	d, has, err := slithub_repodeletion_model.Get(ctx, id)
	if err != nil {
		ctx.APIErrorInternal(err)
		return nil, true
	} else if !has {
		notPendingRestore(ctx, id)
		return nil, true
	}
	repo, err := repo_model.GetRepositoryByID(ctx, id)
	if repo_model.IsErrRepoNotExist(err) {
		notPendingRestore(ctx, id)
		return nil, true
	} else if err != nil {
		ctx.APIErrorInternal(err)
		return nil, true
	}
	if owner, err := repopolicy.IsRepoOwner(ctx, ctx.Doer, repo); err != nil {
		ctx.APIErrorInternal(err)
		return nil, true
	} else if !owner {
		notPendingRestore(ctx, id)
		return nil, true
	}
	if need, err := DoerNeedTwoFactorAuth(ctx, ctx.Doer); err != nil { // BR-IAM-01-024: an owner whose second factor is overdue, as by name
		ctx.APIErrorInternal(err)
		return nil, true
	} else if need {
		notPendingRestore(ctx, id)
		return nil, true
	}
	if err := repo.LoadOwner(ctx); err != nil {
		ctx.APIErrorInternal(err)
		return nil, true
	}
	if _, blocked, err := slithub_signin_model.OrgTwoFactorAccess(ctx, repo.Owner, ctx.Doer, repo.IsPrivate); err != nil { // unreachable today for an owner (RY-12), kept for parity with the by-name path
		ctx.APIErrorInternal(err)
		return nil, true
	} else if blocked {
		notPendingRestore(ctx, id)
		return nil, true
	}
	if !ctx.TokenCanAccessRepo(repo) {
		notPendingRestore(ctx, id)
		return nil, true
	}
	if RefuseTokenTarget(ctx, repo.Owner, repo) || RefuseDelegatedTarget(ctx, repo.Owner, repo) {
		return nil, true
	}
	if r := slithub_ssoenforce.Refuse(ctx, slithub_ssoenforce.Request{Data: ctx.Data, Doer: ctx.Doer, OwnerID: repo.OwnerID}); r != nil {
		ctx.APIError(r.Code, r.Message)
		return nil, true
	}
	if slithub_userclass_readonly.RefuseClassWrite(ctx, repo, ctx.Doer, ctx.Req.Method) { // read-only auditor, as on the restore by name
		ctx.APIError(http.StatusForbidden, "auditors have read-only access to this repository")
		return nil, true
	}
	return d, false
}

func restoreRepo(ctx *context.APIContext, id int64) {
	restoreWith(ctx, func() (*repo_model.Repository, error) { return slithub_repodeletion.Restore(ctx, ctx.Doer, id) })
}

func restoreWith(ctx *context.APIContext, restore func() (*repo_model.Repository, error)) {
	repo, err := restore()
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	perm, err := access_model.GetDoerRepoPermission(ctx, repo, ctx.Doer)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusOK, convert.ToRepo(ctx, repo, perm))
}

// RestoreRepoByName restores the repository of the request when it is pending deletion
func RestoreRepoByName(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/restore repository slithubRestoreRepoByName
	// ---
	// summary: Restore a repository pending deletion by name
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
	//     "$ref": "#/responses/Repository"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/error"
	restoreRepo(ctx, ctx.Repo.Repository.ID)
}

// ListMyRepoDeletions lists the doer's own repositories pending deletion
func ListMyRepoDeletions(ctx *context.APIContext) {
	// swagger:operation GET /user/repo_deletions user slithubListMyRepoDeletions
	// ---
	// summary: List the authenticated user's repositories pending deletion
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
	//     "$ref": "#/responses/SlithubRepoDeletionList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_repodeletion.ListOfOwner(ctx, ctx.Doer, ctx.Doer, opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	writeRepoDeletions(ctx, rows, total, opts.PageSize)
}

// ListOrgRepoDeletions lists the repositories of an organisation or group pending deletion
func ListOrgRepoDeletions(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/repo_deletions organization slithubListOrgRepoDeletions
	// ---
	// summary: List the repositories of an organization or group pending deletion
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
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
	//     "$ref": "#/responses/SlithubRepoDeletionList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_repodeletion.ListOfOwner(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	writeRepoDeletions(ctx, rows, total, opts.PageSize)
}

// ListRepoDeletions lists every repository pending deletion
func ListRepoDeletions(ctx *context.APIContext) {
	// swagger:operation GET /admin/repo_deletions admin slithubListRepoDeletions
	// ---
	// summary: List every repository pending deletion
	// produces:
	// - application/json
	// parameters:
	// - name: q
	//   in: query
	//   description: part of the repository name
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
	//     "$ref": "#/responses/SlithubRepoDeletionList"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_repodeletion.ListAll(ctx, ctx.Doer, ctx.FormTrim("q"), opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	writeRepoDeletions(ctx, rows, total, opts.PageSize)
}

// PurgeRepo deletes a repository pending deletion permanently
func PurgeRepo(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/repo_deletions/{id} admin slithubPurgeRepo
	// ---
	// summary: Delete a repository pending deletion permanently
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the repository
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
	if err := slithub_repodeletion.PermanentDelete(ctx, ctx.Doer, ctx.PathParamInt64("id")); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
