// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_secalert "gitea.dev/services/slithub/secalert"
)

// secret alerts and security settings API (contract S37 section 5, BR-IAM-04-003, BR-IAM-04-009)

// ListSecretAlerts lists the secret alerts of a repository the caller may see
func ListSecretAlerts(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/security_alerts repository slithubListSecretAlerts
	// ---
	// summary: List the secret alerts of a repository visible to the caller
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
	// - name: state
	//   in: query
	//   description: open, dismissed or resolved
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
	//     "$ref": "#/responses/SlithubSecretAlertList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	alerts, total, err := slithub_secalert.List(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, ctx.FormString("state"), opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, slithub_secalert.ToAPI(ctx, alerts...))
}

// GetSecretAlert returns one secret alert
func GetSecretAlert(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/security_alerts/{id} repository slithubGetSecretAlert
	// ---
	// summary: Get a secret alert of a repository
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
	// - name: id
	//   in: path
	//   description: id of the alert
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSecretAlert"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	a, err := slithub_secalert.Get(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, ctx.PathParamInt64("id"))
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_secalert.ToAPI(ctx, a)[0])
}

// CreateSecretAlert records a manual secret alert
func CreateSecretAlert(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/security_alerts repository slithubCreateSecretAlert
	// ---
	// summary: Record a manual secret alert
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
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateSecretAlertOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubSecretAlert"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubCreateSecretAlertOption](ctx)
	a, err := slithub_secalert.Create(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, form.Title, form.State)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusCreated, slithub_secalert.ToAPI(ctx, a)[0])
}

// EditSecretAlert changes the state of a secret alert
func EditSecretAlert(ctx *context.APIContext) {
	// swagger:operation PATCH /repos/{owner}/{repo}/security_alerts/{id} repository slithubEditSecretAlert
	// ---
	// summary: Change the state of a secret alert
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
	// - name: id
	//   in: path
	//   description: id of the alert
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubEditSecretAlertOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSecretAlert"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubEditSecretAlertOption](ctx)
	a, err := slithub_secalert.SetState(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, ctx.PathParamInt64("id"), form.State)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_secalert.ToAPI(ctx, a)[0])
}

// GetSecuritySettings returns the security settings of a repository
func GetSecuritySettings(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/security_settings repository slithubGetSecuritySettings
	// ---
	// summary: Get the security settings of a repository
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
	//     "$ref": "#/responses/SlithubSecuritySettings"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	s, err := slithub_secalert.GetSettings(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, api.SlithubSecuritySettings{SecretScanning: s.SecretScanning})
}

// EditSecuritySettings changes the security settings of a repository
func EditSecuritySettings(ctx *context.APIContext) {
	// swagger:operation PATCH /repos/{owner}/{repo}/security_settings repository slithubEditSecuritySettings
	// ---
	// summary: Change the security settings of a repository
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
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubEditSecuritySettingsOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSecuritySettings"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubEditSecuritySettingsOption](ctx)
	s, err := slithub_secalert.SetSettings(ctx, ctx.Doer, ctx.Repo.Repository, ctx.Repo.Permission, form.SecretScanning)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusOK, api.SlithubSecuritySettings{SecretScanning: s.SecretScanning})
}
