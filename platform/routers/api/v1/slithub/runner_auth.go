// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strings"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	slithub_runner "gitea.dev/services/slithub/runner"
)

// runnerRouteScope resolves the runner scope of the route (contract S39 section 5): repository (0, repo), organisation
// (org, 0), the instance for /admin (0, 0), else the doer's own runners (doer, 0). The service checks the doer.
func runnerRouteScope(ctx *context.APIContext) (ownerID, repoID int64) {
	switch {
	case ctx.Repo != nil && ctx.Repo.Repository != nil:
		return 0, ctx.Repo.Repository.ID
	case ctx.Org != nil && ctx.Org.Organization != nil:
		return ctx.Org.Organization.ID, 0
	case isAdminRoute(strings.TrimPrefix(ctx.Req.URL.Path, setting.AppSubURL)):
		return 0, 0
	}
	return ctx.Doer.ID, 0
}

// isAdminRoute reports a path of the /admin group; the router serves it under /api/v1 (and at the root in Go tests).
func isAdminRoute(p string) bool {
	return strings.HasPrefix(p, "/api/v1/admin/") || strings.HasPrefix(p, "/admin/")
}

func runnerTokenJSON(ctx *context.APIContext, status int, r *actions_model.ActionRunner) {
	ctx.JSON(status, &api.SlithubRunnerToken{
		ID: r.ID, UUID: r.UUID, Name: r.Name, Token: r.Token, Ephemeral: r.Ephemeral, OwnerID: r.OwnerID, RepoID: r.RepoID,
	})
}

// scopedRunner loads the runner of the path inside the route scope; a runner outside it answers 404.
func scopedRunner(ctx *context.APIContext) *actions_model.ActionRunner {
	ownerID, repoID := runnerRouteScope(ctx)
	r, err := actions_model.GetRunnerByID(ctx, ctx.PathParamInt64("runner_id"))
	if err != nil || !r.EditableInContext(ownerID, repoID) {
		ctx.APIError(http.StatusNotFound, "runner not found")
		return nil
	}
	return r
}

// CreateRunner creates a runner with its own authentication token (BR-IAM-05-016 #1).
func CreateRunner(ctx *context.APIContext) {
	// swagger:operation POST /admin/actions/runners admin adminCreateSlithubRunner
	// ---
	// summary: Create a runner with its own authentication token
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/CreateSlithubRunnerOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubRunnerToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"

	// swagger:operation POST /orgs/{org}/actions/runners organization orgCreateSlithubRunner
	// ---
	// summary: Create a runner with its own authentication token
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/CreateSlithubRunnerOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubRunnerToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"

	// swagger:operation POST /repos/{owner}/{repo}/actions/runners repository repoCreateSlithubRunner
	// ---
	// summary: Create a runner with its own authentication token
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
	//     "$ref": "#/definitions/CreateSlithubRunnerOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubRunnerToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"

	// swagger:operation POST /user/actions/runners user userCreateSlithubRunner
	// ---
	// summary: Create a runner with its own authentication token
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/CreateSlithubRunnerOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubRunnerToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.CreateSlithubRunnerOption](ctx)
	ownerID, repoID := runnerRouteScope(ctx)
	r, err := slithub_runner.CreateRunner(ctx, ctx.Doer, ownerID, repoID, slithub_runner.CreateOptions{
		Name: form.Name, Description: form.Description, Labels: form.Labels, Ephemeral: form.Ephemeral,
	})
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	runnerTokenJSON(ctx, http.StatusCreated, r)
}

// RotateRunnerToken gives a runner a new authentication token (BR-IAM-05-016 #4).
func RotateRunnerToken(ctx *context.APIContext) {
	// swagger:operation POST /admin/actions/runners/{runner_id}/token admin adminRotateSlithubRunnerToken
	// ---
	// summary: Rotate the authentication token of a runner
	// produces:
	// - application/json
	// parameters:
	// - name: runner_id
	//   in: path
	//   description: id of the runner
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRunnerToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"

	// swagger:operation POST /orgs/{org}/actions/runners/{runner_id}/token organization orgRotateSlithubRunnerToken
	// ---
	// summary: Rotate the authentication token of a runner
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: runner_id
	//   in: path
	//   description: id of the runner
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRunnerToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"

	// swagger:operation POST /repos/{owner}/{repo}/actions/runners/{runner_id}/token repository repoRotateSlithubRunnerToken
	// ---
	// summary: Rotate the authentication token of a runner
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
	// - name: runner_id
	//   in: path
	//   description: id of the runner
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRunnerToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"

	// swagger:operation POST /user/actions/runners/{runner_id}/token user userRotateSlithubRunnerToken
	// ---
	// summary: Rotate the authentication token of a runner
	// produces:
	// - application/json
	// parameters:
	// - name: runner_id
	//   in: path
	//   description: id of the runner
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubRunnerToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	r := scopedRunner(ctx)
	if r == nil {
		return
	}
	r, err := slithub_runner.RotateToken(ctx, ctx.Doer, r)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	runnerTokenJSON(ctx, http.StatusOK, r)
}

// RevokeRunnerToken revokes the authentication token of a runner; the runner stays listed (BR-IAM-05-016 #3).
func RevokeRunnerToken(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/actions/runners/{runner_id}/token admin adminRevokeSlithubRunnerToken
	// ---
	// summary: Revoke the authentication token of a runner
	// parameters:
	// - name: runner_id
	//   in: path
	//   description: id of the runner
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"

	// swagger:operation DELETE /orgs/{org}/actions/runners/{runner_id}/token organization orgRevokeSlithubRunnerToken
	// ---
	// summary: Revoke the authentication token of a runner
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: runner_id
	//   in: path
	//   description: id of the runner
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"

	// swagger:operation DELETE /repos/{owner}/{repo}/actions/runners/{runner_id}/token repository repoRevokeSlithubRunnerToken
	// ---
	// summary: Revoke the authentication token of a runner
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
	// - name: runner_id
	//   in: path
	//   description: id of the runner
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"

	// swagger:operation DELETE /user/actions/runners/{runner_id}/token user userRevokeSlithubRunnerToken
	// ---
	// summary: Revoke the authentication token of a runner
	// parameters:
	// - name: runner_id
	//   in: path
	//   description: id of the runner
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	r := scopedRunner(ctx)
	if r == nil {
		return
	}
	if err := slithub_runner.RevokeToken(ctx, ctx.Doer, r); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
