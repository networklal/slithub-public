// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"regexp"

	apps_model "gitea.dev/models/slithub/apps"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	auth_service "gitea.dev/services/auth"
	"gitea.dev/services/context"
	slithub_apps "gitea.dev/services/slithub/apps"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
)

// appTokenPath is the path of the installation token mint (contract S34 section 5).
var appTokenPath = regexp.MustCompile(`^/api/v1/app/installations/[0-9]+/access_tokens$`)

// AppTokenRequest reports an unsigned POST to the installation token mint; its credential is the app JWT, verified
// in the handler, so it passes REQUIRE_SIGNIN_VIEW like the OAuth token endpoint (BR-API-04-007).
func AppTokenRequest(ctx *context.APIContext) bool {
	if ctx.IsSigned || ctx.Req.Method != http.MethodPost {
		return false
	}
	p := ctx.Req.URL.Path
	if len(p) < len(setting.AppSubURL) || p[:len(setting.AppSubURL)] != setting.AppSubURL {
		return false
	}
	return appTokenPath.MatchString(p[len(setting.AppSubURL):])
}

// RefuseTokenAsPassword refuses a Basic login whose password was an access or OAuth2 token, not the account password:
// it runs after reqBasicOrRevProxyAuth on the app routes that return a key or widen an app's reach (contract X12c
// 4.1, A-131, BR-API-04-007). A reverse-proxy login passes (IsBasicAuth is false for it).
func RefuseTokenAsPassword(ctx *context.APIContext) {
	if ctx.IsBasicAuth && ctx.Data["LoginMethod"] != auth_service.BasicMethodName {
		ctx.APIError(http.StatusUnauthorized, "auth required")
	}
}

// appsError answers a refusal of the apps service with its status and rule message.
func appsError(ctx *context.APIContext, err error) {
	if e, ok := slithub_apps.AsError(err); ok {
		ctx.APIError(e.Status, e.Msg)
		return
	}
	ctx.APIErrorAuto(err)
}

func orgFilter(ctx *context.APIContext) slithub_apps.Filter {
	return slithub_apps.FilterOf(slithub_apps.Account{User: ctx.Org.Organization.AsUser()})
}

func listApps(ctx *context.APIContext, owner *user_model.User) {
	opts := utils.GetListOptions(ctx)
	res, total, err := slithub_apps.List(ctx, ctx.Doer, owner, opts)
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

func createApp(ctx *context.APIContext, owner *user_model.User) {
	app, err := slithub_apps.Create(ctx, ctx.Doer, owner, *web.GetForm[*api.CreateSlithubAppOption](ctx))
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, slithub_apps.ToAPI(ctx, app, true))
}

func getApp(ctx *context.APIContext) {
	app, err := slithub_apps.Get(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, app)
}

func editApp(ctx *context.APIContext) {
	app, err := slithub_apps.Update(ctx, ctx.Doer, ctx.PathParamInt64("id"), *web.GetForm[*api.EditSlithubAppOption](ctx))
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_apps.ToAPI(ctx, app, true))
}

func deleteApp(ctx *context.APIContext) {
	if err := slithub_apps.Delete(ctx, ctx.Doer, ctx.PathParamInt64("id")); err != nil {
		appsError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func listInstallations(ctx *context.APIContext, f slithub_apps.Filter, appID int64) {
	res, err := slithub_apps.ListInstallations(ctx, ctx.Doer, f, appID)
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.SetTotalCountHeader(int64(len(res)))
	ctx.JSON(http.StatusOK, res)
}

func listDeliveries(ctx *context.APIContext) {
	opts := utils.GetListOptions(ctx)
	res, total, err := slithub_apps.Deliveries(ctx, ctx.Doer, ctx.PathParamInt64("id"), opts)
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

func listKeys(ctx *context.APIContext) {
	res, err := slithub_apps.ListKeys(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

func addKey(ctx *context.APIContext) {
	res, err := slithub_apps.AddKey(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, res)
}

func deleteKey(ctx *context.APIContext) {
	if err := slithub_apps.DeleteKey(ctx, ctx.Doer, ctx.PathParamInt64("id"), ctx.PathParamInt64("key_id")); err != nil {
		appsError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func install(ctx *context.APIContext, acc slithub_apps.Account) {
	form := web.GetForm[*api.CreateSlithubInstallationOption](ctx)
	inst, req, err := slithub_apps.Install(ctx, ctx.Doer, form.AppID, acc, form.Repositories)
	if err != nil {
		appsError(ctx, err)
		return
	}
	if req != nil {
		ctx.JSON(http.StatusAccepted, slithub_apps.RequestAPI(ctx, req))
		return
	}
	app, err := apps_model.GetApp(ctx, inst.AppID)
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	res, err := slithub_apps.InstallationAPI(ctx, app, inst, "install")
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	ctx.JSON(http.StatusCreated, res)
}

func uninstall(ctx *context.APIContext, f slithub_apps.Filter) {
	if err := slithub_apps.Uninstall(ctx, ctx.Doer, f, ctx.PathParamInt64("id")); err != nil {
		appsError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

func approvePermissions(ctx *context.APIContext, f slithub_apps.Filter) {
	res, err := slithub_apps.ApprovePermissions(ctx, ctx.Doer, f, ctx.PathParamInt64("id"))
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, res)
}

func listRequests(ctx *context.APIContext) {
	opts := utils.GetListOptions(ctx)
	res, total, err := slithub_apps.ListRequests(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), opts)
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, res)
}

func createRequest(ctx *context.APIContext) {
	form := web.GetForm[*api.CreateSlithubInstallationOption](ctx)
	req, err := slithub_apps.Request(ctx, ctx.Doer, form.AppID, ctx.Org.Organization.AsUser(), form.Repositories)
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, slithub_apps.RequestAPI(ctx, req))
}

func decide(ctx *context.APIContext, approve bool) {
	req, err := slithub_apps.Decide(ctx, ctx.Doer, ctx.Org.Organization.AsUser(), ctx.PathParamInt64("id"), approve)
	if err != nil {
		appsError(ctx, err)
		return
	}
	ctx.JSON(http.StatusOK, slithub_apps.RequestAPI(ctx, req))
}

func mintToken(ctx *context.APIContext) {
	form := web.GetForm[*api.CreateSlithubAppTokenOption](ctx)
	res, err := slithub_apps.Mint(ctx, ctx.Req.Header.Get("X-App-Jwt"), ctx.PathParamInt64("id"), *form)
	if err != nil {
		if slithub_ratelimit.RespondAPI(ctx, err) { // the per-installation limit (X13-29)
			return
		}
		appsError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, res)
}

// LimitAppMint counts a mint request per client address before the JWT is read: 429 with Retry-After past
// ratelimit.app_mint_limit (X13-29, BR-API-04-007).
func LimitAppMint(ctx *context.APIContext) {
	if _, err := slithub_ratelimit.Hit("app_mint", slithub_ratelimit.ClientKey(nil, ctx.Req.RemoteAddr)); err != nil {
		if !slithub_ratelimit.RespondAPI(ctx, err) {
			ctx.APIErrorInternal(err)
		}
	}
}

// ListMyApps: List the installable apps of the authenticated user
func ListMyApps(ctx *context.APIContext) {
	// swagger:operation GET /user/apps user slithubListMyApps
	// ---
	// summary: List the installable apps of the authenticated user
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
	//     "$ref": "#/responses/SlithubAppList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listApps(ctx, ctx.Doer)
}

// CreateMyApp: Register an installable app of the authenticated user
func CreateMyApp(ctx *context.APIContext) {
	// swagger:operation POST /user/apps user slithubCreateMyApp
	// ---
	// summary: Register an installable app of the authenticated user
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/CreateSlithubAppOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubApp"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createApp(ctx, ctx.Doer)
}

// ListOrgApps: List the installable apps of an organization
func ListOrgApps(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/apps organization slithubListOrgApps
	// ---
	// summary: List the installable apps of an organization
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
	//     "$ref": "#/responses/SlithubAppList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listApps(ctx, ctx.Org.Organization.AsUser())
}

// CreateOrgApp: Register an installable app of an organization
func CreateOrgApp(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/apps organization slithubCreateOrgApp
	// ---
	// summary: Register an installable app of an organization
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
	//     "$ref": "#/definitions/CreateSlithubAppOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubApp"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createApp(ctx, ctx.Org.Organization.AsUser())
}

// GetApp: Get an installable app
func GetApp(ctx *context.APIContext) {
	// swagger:operation GET /apps/{id} user slithubGetApp
	// ---
	// summary: Get an installable app
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubApp"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	getApp(ctx)
}

// EditApp: Change an installable app; raised permissions wait for approval
func EditApp(ctx *context.APIContext) {
	// swagger:operation PATCH /apps/{id} user slithubEditApp
	// ---
	// summary: Change an installable app; raised permissions wait for approval
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/EditSlithubAppOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubApp"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	editApp(ctx)
}

// DeleteApp: Delete an installable app with its installations and bot
func DeleteApp(ctx *context.APIContext) {
	// swagger:operation DELETE /apps/{id} user slithubDeleteApp
	// ---
	// summary: Delete an installable app with its installations and bot
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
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
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	deleteApp(ctx)
}

// ListAppInstallations: List the installations of an app
func ListAppInstallations(ctx *context.APIContext) {
	// swagger:operation GET /apps/{id}/installations user slithubListAppInstallations
	// ---
	// summary: List the installations of an app
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAppInstallationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listInstallations(ctx, slithub_apps.Filter{}, ctx.PathParamInt64("id"))
}

// ListAppDeliveries: List the webhook deliveries of an app
func ListAppDeliveries(ctx *context.APIContext) {
	// swagger:operation GET /apps/{id}/deliveries user slithubListAppDeliveries
	// ---
	// summary: List the webhook deliveries of an app
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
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
	//     "$ref": "#/responses/SlithubAppDeliveryList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listDeliveries(ctx)
}

// ListAppKeys: List the keys of an app
func ListAppKeys(ctx *context.APIContext) {
	// swagger:operation GET /apps/{id}/keys user slithubListAppKeys
	// ---
	// summary: List the keys of an app
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAppKeyList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listKeys(ctx)
}

// AddAppKey: Generate a private key of an app, shown once
func AddAppKey(ctx *context.APIContext) {
	// swagger:operation POST /apps/{id}/keys user slithubAddAppKey
	// ---
	// summary: Generate a private key of an app, shown once
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubAppKeyCreated"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	addKey(ctx)
}

// DeleteAppKey: Delete a key of an app
func DeleteAppKey(ctx *context.APIContext) {
	// swagger:operation DELETE /apps/{id}/keys/{key_id} user slithubDeleteAppKey
	// ---
	// summary: Delete a key of an app
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// - name: key_id
	//   in: path
	//   description: id of the key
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
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	deleteKey(ctx)
}

// ListMyInstallations: List the app installations on the authenticated user
func ListMyInstallations(ctx *context.APIContext) {
	// swagger:operation GET /user/installations user slithubListMyInstallations
	// ---
	// summary: List the app installations on the authenticated user
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAppInstallationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listInstallations(ctx, slithub_apps.FilterOf(slithub_apps.Account{User: ctx.Doer}), 0)
}

// InstallOnMe: Install an app on repositories of the authenticated user
func InstallOnMe(ctx *context.APIContext) {
	// swagger:operation POST /user/installations user slithubInstallOnMe
	// ---
	// summary: Install an app on repositories of the authenticated user
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/CreateSlithubInstallationOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubAppInstallation"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	install(ctx, slithub_apps.Account{User: ctx.Doer})
}

// UninstallMine: Uninstall an app from the authenticated user
func UninstallMine(ctx *context.APIContext) {
	// swagger:operation DELETE /user/installations/{id} user slithubUninstallMine
	// ---
	// summary: Uninstall an app from the authenticated user
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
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
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	uninstall(ctx, slithub_apps.FilterOf(slithub_apps.Account{User: ctx.Doer}))
}

// ApproveMyPermissions: Approve the updated permissions of an installation
func ApproveMyPermissions(ctx *context.APIContext) {
	// swagger:operation POST /user/installations/{id}/permissions/approve user slithubApproveMyPermissions
	// ---
	// summary: Approve the updated permissions of an installation
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAppInstallation"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	approvePermissions(ctx, slithub_apps.FilterOf(slithub_apps.Account{User: ctx.Doer}))
}

// ListOrgInstallations: List the app installations of an organization
func ListOrgInstallations(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/installations organization slithubListOrgInstallations
	// ---
	// summary: List the app installations of an organization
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
	//     "$ref": "#/responses/SlithubAppInstallationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listInstallations(ctx, orgFilter(ctx), 0)
}

// InstallOnOrg: Install an app on repositories of an organization; 202 when it needs owner approval
func InstallOnOrg(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/installations organization slithubInstallOnOrg
	// ---
	// summary: Install an app on repositories of an organization; 202 when it needs owner approval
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
	//     "$ref": "#/definitions/CreateSlithubInstallationOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubAppInstallation"
	//   "202":
	//     "$ref": "#/responses/SlithubAppInstallRequest"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	install(ctx, slithub_apps.Account{User: ctx.Org.Organization.AsUser()})
}

// UninstallOrg: Uninstall an app from an organization
func UninstallOrg(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/installations/{id} organization slithubUninstallOrg
	// ---
	// summary: Uninstall an app from an organization
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: id of the app or installation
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
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	uninstall(ctx, orgFilter(ctx))
}

// ApproveOrgPermissions: Approve the updated permissions of an installation
func ApproveOrgPermissions(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/installations/{id}/permissions/approve organization slithubApproveOrgPermissions
	// ---
	// summary: Approve the updated permissions of an installation
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAppInstallation"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	approvePermissions(ctx, orgFilter(ctx))
}

// ListOrgInstallRequests: List the app install requests of an organization
func ListOrgInstallRequests(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/installation_requests organization slithubListOrgInstallRequests
	// ---
	// summary: List the app install requests of an organization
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
	//     "$ref": "#/responses/SlithubAppInstallRequestList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listRequests(ctx)
}

// CreateOrgInstallRequest: Request an app installation from the owners of an organization
func CreateOrgInstallRequest(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/installation_requests organization slithubCreateOrgInstallRequest
	// ---
	// summary: Request an app installation from the owners of an organization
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
	//     "$ref": "#/definitions/CreateSlithubInstallationOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubAppInstallRequest"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createRequest(ctx)
}

// ApproveOrgInstallRequest: Approve an app install request
func ApproveOrgInstallRequest(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/installation_requests/{id}/approve organization slithubApproveOrgInstallRequest
	// ---
	// summary: Approve an app install request
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAppInstallRequest"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	decide(ctx, true)
}

// DenyOrgInstallRequest: Deny an app install request
func DenyOrgInstallRequest(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/installation_requests/{id}/deny organization slithubDenyOrgInstallRequest
	// ---
	// summary: Deny an app install request
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   description: name of the organization
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAppInstallRequest"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	decide(ctx, false)
}

// ListAdminInstallations: List the instance installations of apps
func ListAdminInstallations(ctx *context.APIContext) {
	// swagger:operation GET /admin/installations admin slithubListAdminInstallations
	// ---
	// summary: List the instance installations of apps
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAppInstallationList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	listInstallations(ctx, slithub_apps.Filter{Any: true}, 0)
}

// InstallOnInstance: Install an app on repositories of any owner (owner/name)
func InstallOnInstance(ctx *context.APIContext) {
	// swagger:operation POST /admin/installations admin slithubInstallOnInstance
	// ---
	// summary: Install an app on repositories of any owner (owner/name)
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: body
	//   in: body
	//   required: true
	//   schema:
	//     "$ref": "#/definitions/CreateSlithubInstallationOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubAppInstallation"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	install(ctx, slithub_apps.Account{})
}

// UninstallAdmin: Uninstall an app installation
func UninstallAdmin(ctx *context.APIContext) {
	// swagger:operation DELETE /admin/installations/{id} admin slithubUninstallAdmin
	// ---
	// summary: Uninstall an app installation
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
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
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	uninstall(ctx, slithub_apps.Filter{Any: true})
}

// ApproveAdminPermissions: Approve the updated permissions of an instance installation
func ApproveAdminPermissions(ctx *context.APIContext) {
	// swagger:operation POST /admin/installations/{id}/permissions/approve admin slithubApproveAdminPermissions
	// ---
	// summary: Approve the updated permissions of an instance installation
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubAppInstallation"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	approvePermissions(ctx, slithub_apps.Filter{Target: apps_model.TargetInstance})
}

// MintAppToken: Mint an installation token with the app JWT in X-App-Jwt
func MintAppToken(ctx *context.APIContext) {
	// swagger:operation POST /app/installations/{id}/access_tokens user slithubMintAppToken
	// ---
	// summary: Mint an installation token with the app JWT in X-App-Jwt
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: id
	//   in: path
	//   description: id of the app or installation
	//   type: integer
	//   format: int64
	//   required: true
	// - name: X-App-Jwt
	//   in: header
	//   description: RS256 JWT of the app (iss = app ID)
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   required: false
	//   schema:
	//     "$ref": "#/definitions/CreateSlithubAppTokenOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubAppToken"
	//   "401":
	//     "$ref": "#/responses/unauthorized"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	mintToken(ctx)
}
