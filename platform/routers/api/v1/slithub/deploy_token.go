// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"

	auth_model "gitea.dev/models/auth"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/perm"
	deploytoken_model "gitea.dev/models/slithub/deploytoken"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_deploytoken "gitea.dev/services/slithub/deploytoken"
	slithub_oauthtoken "gitea.dev/services/slithub/oauthtoken"
)

func deployTokenJSON(t *slithub_deploytoken.Token) *api.SlithubDeployToken {
	return &api.SlithubDeployToken{ID: t.Key.ID, Name: t.Key.Name, Username: t.Username(), Scopes: t.Scopes(),
		ExpiresAt: t.ExpiresAt(), Created: t.Created(), Token: t.Key.Token}
}

func deployTokenError(ctx *context.APIContext, err error) {
	if e, ok := slithub_deploytoken.AsError(err); ok {
		ctx.APIError(e.Status, e.Msg)
		return
	}
	if deploykey_model.IsErrDeployKeyNameAlreadyUsed(err) {
		ctx.APIError(http.StatusUnprocessableEntity, "A key with the same name already exists")
		return
	}
	ctx.APIErrorAuto(err)
}

func deployTokenList(ctx *context.APIContext, list []*slithub_deploytoken.Token, total int64, pageSize int, err error) {
	if err != nil {
		deployTokenError(ctx, err)
		return
	}
	out := make([]*api.SlithubDeployToken, 0, len(list))
	for _, t := range list {
		out = append(out, deployTokenJSON(t))
	}
	ctx.SetLinkHeader(total, pageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, out)
}

func deployTokenOptions(ctx *context.APIContext) slithub_deploytoken.Options {
	form := web.GetForm[*api.SlithubCreateDeployTokenOption](ctx)
	return slithub_deploytoken.Options{Name: form.Name, Username: form.Username, Scopes: form.Scopes, ExpiresAt: form.ExpiresAt}
}

// refuseRegistryScopes answers 403 when the calling credential may not mint the registry scopes it asks for (SEC-S43f):
// the registries refuse OAuth tokens and need a package scope, so a deploy token must not give either away.
// A list that does not parse is left to the service, which answers 422. No ApiTokenScope means no scoped token.
func refuseRegistryScopes(ctx *context.APIContext, scopes []string) bool {
	if _, _, err := deploytoken_model.ParseScopes(scopes); err != nil {
		return false
	}
	tokenScope, scoped := ctx.Data["ApiTokenScope"].(auth_model.AccessTokenScope)
	for _, s := range scopes {
		mode, registry := deploytoken_model.RegistryScopeMode(s)
		if !registry {
			continue
		}
		if slithub_oauthtoken.IsOAuthCredential(ctx.Data) {
			ctx.APIError(http.StatusForbidden, "scopes: rule no_registry_scope_by_oauth: an OAuth token cannot create a deploy token with the registry scope "+s)
			return true
		}
		if !scoped {
			continue
		}
		level, name := auth_model.Read, "read:package"
		if mode >= perm.AccessModeWrite {
			level, name = auth_model.Write, "write:package"
		}
		if allow, err := tokenScope.HasScope(auth_model.GetRequiredScopes(level, auth_model.AccessTokenScopeCategoryPackage)...); err != nil || !allow {
			ctx.APIError(http.StatusForbidden, "scopes: rule token_scope_below_registry_scope: "+s+" needs an access token with "+name)
			return true
		}
	}
	return false
}

// ListRepoDeployTokens lists the deploy tokens of a repository
func ListRepoDeployTokens(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/deploy_tokens repository repoListDeployTokens
	// ---
	// summary: List the deploy tokens of a repository, newest first (never a value)
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: page
	//   in: query
	//   type: integer
	// - name: limit
	//   in: query
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubDeployTokenList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	list, total, err := slithub_deploytoken.ListForRepo(ctx, ctx.Doer, ctx.Repo.Repository, opts)
	deployTokenList(ctx, list, total, opts.PageSize, err)
}

// CreateRepoDeployToken creates a project deploy token
func CreateRepoDeployToken(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/deploy_tokens repository repoCreateDeployTokenSlithub
	// ---
	// summary: Create a project deploy token (username and token pair for Git over HTTP and LFS)
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateDeployTokenOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubDeployToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	opt := deployTokenOptions(ctx)
	if refuseRegistryScopes(ctx, opt.Scopes) {
		return
	}
	t, err := slithub_deploytoken.CreateForRepo(ctx, ctx.Doer, ctx.Repo.Repository, opt)
	if err != nil {
		deployTokenError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, deployTokenJSON(t))
}

// DeleteRepoDeployToken deletes a project deploy token
func DeleteRepoDeployToken(ctx *context.APIContext) {
	// swagger:operation DELETE /repos/{owner}/{repo}/deploy_tokens/{id} repository repoDeleteDeployToken
	// ---
	// summary: Delete a project deploy token
	// parameters:
	// - name: owner
	//   in: path
	//   type: string
	//   required: true
	// - name: repo
	//   in: path
	//   type: string
	//   required: true
	// - name: id
	//   in: path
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
	if err := slithub_deploytoken.DeleteForRepo(ctx, ctx.Doer, ctx.Repo.Repository, ctx.PathParamInt64("id")); err != nil {
		deployTokenError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}

// ListOrgDeployTokens lists the group deploy tokens of an organisation
func ListOrgDeployTokens(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/deploy_tokens organization orgListDeployTokens
	// ---
	// summary: List the group deploy tokens of an organisation, newest first (never a value)
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   type: string
	//   required: true
	// - name: page
	//   in: query
	//   type: integer
	// - name: limit
	//   in: query
	//   type: integer
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubDeployTokenList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	opts := utils.GetListOptions(ctx)
	list, total, err := slithub_deploytoken.ListForOrg(ctx, ctx.Doer, ctx.Org.Organization, opts)
	deployTokenList(ctx, list, total, opts.PageSize, err)
}

// CreateOrgDeployToken creates a group deploy token
func CreateOrgDeployToken(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/deploy_tokens organization orgCreateDeployToken
	// ---
	// summary: Create a group deploy token; it reaches the repositories of the group and of its subgroups
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: org
	//   in: path
	//   type: string
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubCreateDeployTokenOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubDeployToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	opt := deployTokenOptions(ctx)
	if refuseRegistryScopes(ctx, opt.Scopes) {
		return
	}
	t, err := slithub_deploytoken.CreateForOrg(ctx, ctx.Doer, ctx.Org.Organization, opt)
	if err != nil {
		deployTokenError(ctx, err)
		return
	}
	ctx.JSON(http.StatusCreated, deployTokenJSON(t))
}

// DeleteOrgDeployToken deletes a group deploy token
func DeleteOrgDeployToken(ctx *context.APIContext) {
	// swagger:operation DELETE /orgs/{org}/deploy_tokens/{id} organization orgDeleteDeployToken
	// ---
	// summary: Delete a group deploy token
	// parameters:
	// - name: org
	//   in: path
	//   type: string
	//   required: true
	// - name: id
	//   in: path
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
	if err := slithub_deploytoken.DeleteForOrg(ctx, ctx.Doer, ctx.Org.Organization, ctx.PathParamInt64("id")); err != nil {
		deployTokenError(ctx, err)
		return
	}
	ctx.Status(http.StatusNoContent)
}
