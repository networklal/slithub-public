// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"time"

	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	org_service "gitea.dev/services/org"
	"gitea.dev/services/slithub/ssoadmin"
)

func ssoEnforcement(ctx *context.APIContext, ownerID int64) {
	e, err := ssoadmin.Enforced(ctx, ownerID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	res := &api.SlithubSSOEnforcement{Enforced: e != nil}
	if e != nil {
		at := time.Unix(e.EnforcedUnix, 0).UTC()
		res.EnforcedAt = &at
	}
	ctx.JSON(http.StatusOK, res)
}

func setSSOEnforcement(ctx *context.APIContext, ownerID int64) {
	form := web.GetForm[*api.SlithubSSOEnforcementOption](ctx)
	if form.Enforced == nil {
		ctx.APIError(http.StatusUnprocessableEntity, "sso: rule enforced: enforced is required")
		return
	}
	if _, err := ssoadmin.SetEnforcement(ctx, ctx.Doer, ownerID, *form.Enforced, org_service.RemoveOrgUser); err != nil {
		samlError(ctx, err)
		return
	}
	ssoEnforcement(ctx, ownerID)
}

// GetOrgSSOEnforcement answers whether an organisation requires SSO
func GetOrgSSOEnforcement(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/sso_enforcement organization orgGetSSOEnforcement
	// ---
	// summary: Get the SSO enforcement of an organisation or group
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSSOEnforcement"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	ssoEnforcement(ctx, ctx.Org.Organization.ID)
}

// SetOrgSSOEnforcement turns SSO enforcement of an organisation on or off
func SetOrgSSOEnforcement(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/sso_enforcement organization orgSetSSOEnforcement
	// ---
	// summary: Turn SSO enforcement of an organisation or group on or off; enabling removes members without an IdP identity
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
	//     "$ref": "#/definitions/SlithubSSOEnforcementOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSSOEnforcement"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	setSSOEnforcement(ctx, ctx.Org.Organization.ID)
}

// GetInstanceSSOEnforcement answers whether the instance requires SSO
func GetInstanceSSOEnforcement(ctx *context.APIContext) {
	// swagger:operation GET /admin/sso_enforcement admin adminGetSSOEnforcement
	// ---
	// summary: Get the instance SSO enforcement
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSSOEnforcement"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	ssoEnforcement(ctx, 0)
}

// SetInstanceSSOEnforcement turns instance SSO enforcement on or off
func SetInstanceSSOEnforcement(ctx *context.APIContext) {
	// swagger:operation PUT /admin/sso_enforcement admin adminSetSSOEnforcement
	// ---
	// summary: Turn instance SSO enforcement on or off (blocks members without an SSO session, removes nobody)
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/SlithubSSOEnforcementOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubSSOEnforcement"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	setSSOEnforcement(ctx, 0)
}

func toSSOAuthorization(a *slithub_ssoenforce_model.Authorization) *api.SlithubSSOAuthorization {
	return &api.SlithubSSOAuthorization{ID: a.ID, Kind: a.Kind, CredentialID: a.CredentialID, CreatedAt: time.Unix(a.CreatedUnix, 0).UTC()}
}

// ListSSOAuthorizations lists the doer's own credentials authorized for an organisation
func ListSSOAuthorizations(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/sso_authorizations organization orgListSSOAuthorizations
	// ---
	// summary: List the doer's credentials authorized for SSO access to an organisation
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
	//     "$ref": "#/responses/SlithubSSOAuthorizationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	rows, total, err := slithub_ssoenforce_model.ListAuthorizationsPage(ctx, ctx.Doer.ID, ctx.Org.Organization.ID, opts)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	mine := make([]*api.SlithubSSOAuthorization, 0, len(rows))
	for _, r := range rows {
		mine = append(mine, toSSOAuthorization(r))
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, mine)
}

// AddSSOAuthorization authorizes one of the doer's credentials for an organisation
func AddSSOAuthorization(ctx *context.APIContext) {
	// swagger:operation PUT /orgs/{org}/sso_authorizations organization orgAddSSOAuthorization
	// ---
	// summary: Authorize one of the doer's tokens or SSH keys for SSO access to an organisation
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
	//     "$ref": "#/definitions/SlithubSSOAuthorizationOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/empty"
	//   "201":
	//     "$ref": "#/responses/empty"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubSSOAuthorizationOption](ctx)
	created, err := ssoadmin.Authorize(ctx, ctx.Doer, ctx.Org.Organization.ID, form.Kind, form.CredentialID)
	if err != nil {
		samlError(ctx, err)
		return
	}
	if created {
		ctx.Status(http.StatusCreated)
		return
	}
	ctx.Status(http.StatusOK)
}

// DeleteSSOAuthorization revokes the SSO authorization of one of the doer's credentials
func DeleteSSOAuthorization(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/sso_authorizations/{kind}/{id} organization orgDeleteSSOAuthorization
	// ---
	// summary: Revoke the SSO authorization of one of the doer's credentials
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: kind
	//   in: path
	//   description: token or ssh_key
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: ID of the token or SSH key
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
	//   "422":
	//     "$ref": "#/responses/validationError"
	if err := ssoadmin.Revoke(ctx, ctx.Doer, ctx.Org.Organization.ID, ctx.PathParam("kind"), ctx.PathParamInt64("id")); err != nil {
		samlError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
