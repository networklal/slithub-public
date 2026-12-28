// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	"gitea.dev/services/slithub/ssoadmin"
)

func revokeSSO(ctx *context.APIContext, ownerID int64) {
	form := web.GetForm[*api.SlithubSSORevokeOption](ctx)
	res, err := ssoadmin.RevokeAuthorizations(ctx, ctx.Doer, ssoadmin.RevokeOptions{OwnerID: ownerID, User: form.User, AllUsers: form.AllUsers, Kind: form.Kind})
	if err != nil {
		samlError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, &api.SlithubSSORevokeResult{Tokens: res.Tokens, SSHKeys: res.SSHKeys, Users: res.Users})
}

func listSSORevocations(ctx *context.APIContext, ownerID int64) {
	opts := utils.GetListOptions(ctx)
	rows, total, err := ssoadmin.ListRevocations(ctx, ctx.Doer, ownerID, ctx.FormTrim("user"), ctx.FormTrim("kind"), opts)
	if err != nil {
		samlError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, rows)
}

// AdminRevokeSSO revokes the SSO authorizations of one user's or every user's credentials at instance scope
func AdminRevokeSSO(ctx *context.APIContext) {
	// swagger:operation POST /admin/sso_revocations admin adminRevokeSSOAuthorizations
	// ---
	// summary: Revoke the SSO authorizations of the tokens, SSH keys or both of one user or of all users; the credentials then fail authentication everywhere and cannot be authorized again
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubSSORevokeOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSSORevokeResult"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	revokeSSO(ctx, 0)
}

// AdminListSSORevocations lists the credentials revoked at instance scope
func AdminListSSORevocations(ctx *context.APIContext) {
	// swagger:operation GET /admin/sso_revocations admin adminListSSORevocations
	// ---
	// summary: List the credentials whose SSO authorizations were revoked at instance scope
	// produces:
	// - application/json
	// parameters:
	// - name: user
	//   in: query
	//   description: name of the credential owner
	//   type: string
	// - name: kind
	//   in: query
	//   description: token or ssh_key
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
	//     "$ref": "#/responses/SlithubSSORevocationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listSSORevocations(ctx, 0)
}

// OrgRevokeSSO revokes the SSO authorizations of one member's or every member's credentials for an organisation
func OrgRevokeSSO(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/sso_revocations organization orgRevokeSSOAuthorizations
	// ---
	// summary: Revoke the SSO authorizations of the tokens, SSH keys or both of one member or of all members; the credentials are then refused on this organisation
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
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubSSORevokeOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSSORevokeResult"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	revokeSSO(ctx, ctx.Org.Organization.ID)
}

// OrgListSSORevocations lists the credentials revoked for an organisation
func OrgListSSORevocations(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/sso_revocations organization orgListSSORevocations
	// ---
	// summary: List the credentials whose SSO authorizations were revoked for an organisation
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: user
	//   in: query
	//   description: name of the credential owner
	//   type: string
	// - name: kind
	//   in: query
	//   description: token or ssh_key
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
	//     "$ref": "#/responses/SlithubSSORevocationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listSSORevocations(ctx, ctx.Org.Organization.ID)
}
