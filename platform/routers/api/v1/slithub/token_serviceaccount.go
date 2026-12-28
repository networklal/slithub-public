// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"fmt"
	"net/http"
	"strings"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/slithub/serviceaccount"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/credtype"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_token "gitea.dev/services/slithub/token"
)

func serviceAccountJSON(ctx *context.APIContext, status int, u *user_model.User, row *serviceaccount.ServiceAccount) {
	ctx.JSON(status, &api.SlithubServiceAccount{
		ID: u.ID, Login: u.Name, Level: row.Level, OrgID: row.OrgID, RepoID: row.RepoID, Created: row.CreatedUnix.AsTime().UTC(),
	})
}

// nameRefused reports an upstream name or e-mail rule refusal (422).
func nameRefused(err error) bool {
	return user_model.IsErrUserAlreadyExist(err) || user_model.IsErrEmailAlreadyUsed(err) || db.IsErrNameReserved(err) ||
		db.IsErrNameCharsNotAllowed(err) || db.IsErrNamePatternNotAllowed(err)
}

func createServiceAccount(ctx *context.APIContext, opts slithub_token.CreateServiceAccountOptions) {
	u, err := slithub_token.CreateServiceAccount(ctx, ctx.Doer, opts)
	if err != nil {
		if nameRefused(err) {
			ctx.APIError(http.StatusUnprocessableEntity, err.Error())
			return
		}
		ctx.APIErrorAuto(err)
		return
	}
	_, row, err := slithub_token.GetServiceAccount(ctx, u.Name, 0)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	serviceAccountJSON(ctx, http.StatusCreated, u, row)
}

func listServiceAccounts(ctx *context.APIContext, orgID int64) {
	opts := utils.GetListOptions(ctx)
	list, total, err := slithub_token.ListServiceAccounts(ctx, ctx.Doer, orgID, opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, list)
}

// AdminCreateServiceAccount creates a service account
func AdminCreateServiceAccount(ctx *context.APIContext) {
	// swagger:operation POST /admin/service_accounts admin adminCreateServiceAccount
	// ---
	// summary: Create a service account (a bot user that authenticates only with tokens)
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateServiceAccountOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubServiceAccount"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubCreateServiceAccountOption](ctx)
	createServiceAccount(ctx, slithub_token.CreateServiceAccountOptions{Name: form.Name, Level: form.Level, Org: form.Org, Repo: form.Repo})
}

// AdminListServiceAccounts lists every service account
func AdminListServiceAccounts(ctx *context.APIContext) {
	// swagger:operation GET /admin/service_accounts admin adminListServiceAccounts
	// ---
	// summary: List service accounts, newest first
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
	//     "$ref": "#/responses/SlithubServiceAccountList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	listServiceAccounts(ctx, 0)
}

// AdminRenameServiceAccount renames a service account
func AdminRenameServiceAccount(ctx *context.APIContext) {
	// swagger:operation PATCH /admin/service_accounts/{username} admin adminRenameServiceAccount
	// ---
	// summary: Rename a service account
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: name of the service account
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubRenameServiceAccountOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubServiceAccount"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubRenameServiceAccountOption](ctx)
	u, row, err := slithub_token.GetServiceAccount(ctx, ctx.PathParam("username"), 0)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	if err := slithub_token.RenameServiceAccount(ctx, ctx.Doer, u, form.Name); err != nil {
		if nameRefused(err) {
			ctx.APIError(http.StatusUnprocessableEntity, err.Error())
			return
		}
		ctx.APIErrorAuto(err)
		return
	}
	u.Name = form.Name
	serviceAccountJSON(ctx, http.StatusOK, u, row)
}

// AdminDeleteServiceAccount deletes a service account
func AdminDeleteServiceAccount(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/service_accounts/{username} admin adminDeleteServiceAccount
	// ---
	// summary: Delete a service account; remove_contributions also deletes the issues and comments it wrote
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   description: name of the service account
	//   type: string
	//   required: true
	// - name: remove_contributions
	//   in: query
	//   description: also delete the issues and comments it wrote
	//   type: boolean
	// responses:
	//   "204":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	u, _, err := slithub_token.GetServiceAccount(ctx, ctx.PathParam("username"), 0)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	if err := slithub_token.DeleteServiceAccount(ctx, ctx.Doer, u, ctx.FormBool("remove_contributions")); err != nil {
		erasureError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// CreateOrgServiceAccount creates an organisation-level service account
func CreateOrgServiceAccount(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/service_accounts organization orgCreateServiceAccount
	// ---
	// summary: Create a service account of the organisation (owners, while service_account.owner_create is on)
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
	//     "$ref": "#/definitions/SlithubCreateServiceAccountOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubServiceAccount"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubCreateServiceAccountOption](ctx)
	createServiceAccount(ctx, slithub_token.CreateServiceAccountOptions{Name: form.Name, Level: serviceaccount.LevelOrg, Org: ctx.Org.Organization.Name})
}

// ListOrgServiceAccounts lists the organisation's service accounts
func ListOrgServiceAccounts(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/service_accounts organization orgListServiceAccounts
	// ---
	// summary: List the service accounts of the organisation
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
	//     "$ref": "#/responses/SlithubServiceAccountList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	listServiceAccounts(ctx, ctx.Org.Organization.ID)
}

// CreateServiceAccountToken creates a token of an organisation-level service account
func CreateServiceAccountToken(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/service_accounts/{username}/tokens organization orgCreateServiceAccountToken
	// ---
	// summary: Create an access token of a service account of the organisation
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
	// - name: username
	//   in: path
	//   description: name of the service account
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/CreateAccessTokenOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/AccessToken"
	//   "400":
	//     "$ref": "#/responses/error"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.CreateAccessTokenOption](ctx)
	sa, _, err := slithub_token.GetServiceAccount(ctx, ctx.PathParam("username"), ctx.Org.Organization.ID)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	t := &auth_model.AccessToken{UID: sa.ID, Name: form.Name}
	exist, err := auth_model.AccessTokenByNameExists(ctx, t)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	if exist {
		ctx.APIError(http.StatusBadRequest, "access token name has been used already")
		return
	}
	scope, err := auth_model.AccessTokenScope(strings.Join(form.Scopes, ",")).Normalize()
	if err != nil {
		ctx.APIError(http.StatusBadRequest, fmt.Sprintf("invalid access token scope provided: %v", err))
		return
	}
	if scope == "" {
		ctx.APIError(http.StatusBadRequest, "access token must have a scope")
		return
	}
	if admin, _ := scope.HasAnyScope(auth_model.AccessTokenScopeReadAdmin, auth_model.AccessTokenScopeWriteAdmin); admin {
		ctx.APIError(http.StatusBadRequest, "a service account token cannot have an admin scope")
		return
	}
	t.Scope = scope
	t.Type = credtype.KeyServiceAccount // slithub: BR-IAM-05-001
	if err := slithub_credential.NewAccessToken(ctx, ctx.Doer, t, form.ExpiresAt, form.Description); err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	ctx.JSON(http.StatusCreated, &api.AccessToken{
		ID: t.ID, Name: t.Name, Token: t.Token, TokenLastEight: t.TokenLastEight, Scopes: t.Scope.StringSlice(),
	})
}
