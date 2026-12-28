// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strings"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/tokenscope"
	user_model "gitea.dev/models/user"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/routers/api/v1/utils"
	"gitea.dev/services/context"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_oauthapproval "gitea.dev/services/slithub/oauthapproval"
	slithub_token "gitea.dev/services/slithub/token"

	"github.com/go-chi/chi/v5"
)

// RefuseRestrictedCredential refuses (403) a request whose access token has a restriction row on a route that creates a
// credential or changes a restriction: a restricted token, also as the Basic password, cannot mint a token, a key or an
// OAuth application (BR-IAM-05-003, contract X11a section 4.3).
func RefuseRestrictedCredential(ctx *context.APIContext) {
	if tokenscope.RestrictedCredential(ctx, ctx.Data) {
		ctx.APIError(http.StatusForbidden, "token: rule restriction: a restricted access token cannot create credentials or change a restriction")
	}
}

// targetedPrefixes are the route patterns whose target (repository or owner) is checked against a token restriction
// (contract X11a section 4.7, "checked" rows): repoAssignment, orgAssignment, /repositories/{id} and packageAssignment.
var targetedPrefixes = []string{
	"/repos/{username}/{reponame}",
	"/user/starred/{username}/{reponame}",
	"/orgs/{org}",
	"/teams/{teamid}",
	"/repositories/{id}",
	"/packages/{username}",
}

// targetedRoute reports whether the route pattern p (without /api/v1) checks its target or only serves the token's
// own identity; an empty pattern is untargeted (fail closed).
func targetedRoute(p string) bool {
	switch p {
	case "/user", "/token", "/version", "/credential_types": // slithub: BR-IAM-05-001 (the catalogue reads no target)
		return true
	}
	for _, pre := range targetedPrefixes {
		if p == pre || strings.HasPrefix(p, pre+"/") {
			return true
		}
	}
	return false
}

// RefuseUntargetedRestrictedToken refuses (403) a restricted access token on every API route that checks no
// repository or owner target, so a route a later slice adds is refused until it is listed as checked (BR-IAM-05-003
// #2, contract X11a section 4.7, fail closed as GraphQL). It runs before the handler, so the refusal of a search
// route such as /repos/issues/search never depends on the state of the asynchronous issue indexer.
func RefuseUntargetedRestrictedToken(ctx *context.APIContext) {
	p := ""
	if rc := chi.RouteContext(ctx); rc != nil {
		p = strings.TrimPrefix(rc.RoutePattern(), "/api/v1")
	}
	if targetedRoute(p) {
		return
	}
	if tokenscope.RestrictedCredential(ctx, ctx.Data) {
		ctx.APIError(http.StatusForbidden, "token: rule restriction: a restricted access token cannot use a route without a repository or owner target")
	}
}

// RefuseTokenTarget applies tokenscope.Check to a token-authenticated request on repo of owner, or on the organisation
// owner when repo is nil; it answers 404 outside a restriction and 401 when a policy blocks the token (BR-IAM-05-003,
// BR-IAM-05-008).
func RefuseTokenTarget(ctx *context.APIContext, owner *user_model.User, repo *repo_model.Repository) bool {
	id, checked := tokenscope.CheckedCredential(ctx.Data)
	if !checked || ctx.Doer == nil || owner == nil {
		return false
	}
	req := tokenscope.Request{TokenID: id, Doer: ctx.Doer, Owner: owner, GrantID: tokenscope.CredentialGrantID(ctx.Data),
		Read: ctx.Req.Method == http.MethodGet || ctx.Req.Method == http.MethodHead}
	if repo != nil {
		req.RepoID, req.RepoPrivate = repo.ID, repo.IsPrivate
	}
	if rc := chi.RouteContext(ctx); rc != nil {
		req.Route = rc.RoutePattern()
	}
	err := tokenscope.Check(ctx, req)
	switch {
	case err == nil:
		return false
	case errors.Is(err, tokenscope.ErrOutside):
		ctx.APIErrorNotFound()
	case errors.Is(err, tokenscope.ErrAppRestricted): // contract S42 Reading R3
		if slithub_oauthapproval.Visible(ctx, ctx.Doer, owner, repo) {
			ctx.APIError(http.StatusForbidden, err.Error())
		} else {
			ctx.APIErrorNotFound()
		}
	default:
		if !organization.HasOrgOrUserVisible(ctx, owner, ctx.Doer) { // X11-14: the 401 names the owner
			ctx.APIErrorNotFound()
			return true
		}
		ctx.APIError(http.StatusUnauthorized, err.Error())
	}
	return true
}

func restrictionJSON(ctx *context.APIContext, r *tokenscope.Restriction) {
	out := &api.SlithubTokenRestriction{TokenID: r.TokenID, Repositories: []string{}}
	if u, err := user_model.GetUserByID(ctx, r.OwnerID); err == nil {
		out.Owner = u.Name
	}
	for _, id := range r.RepoIDs {
		if repo, err := repo_model.GetRepositoryByID(ctx, id); err == nil {
			out.Repositories = append(out.Repositories, repo.Name)
		}
	}
	ctx.JSON(http.StatusOK, out)
}

// GetTokenRestriction shows the restriction of an access token
func GetTokenRestriction(ctx *context.APIContext) {
	// swagger:operation GET /users/{username}/tokens/{id}/restriction user userGetTokenRestriction
	// ---
	// summary: Get the restriction of an access token
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   type: integer
	//   format: int64
	//   required: true
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubTokenRestriction"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	if !(ctx.Doer.ID == ctx.ContextUser.ID || ctx.Doer.IsAdmin) {
		ctx.APIError(http.StatusForbidden, "only the token owner or an administrator may read a restriction")
		return
	}
	r, err := tokenscope.GetRestriction(ctx, ctx.PathParamInt64("id"))
	if err != nil {
		ctx.APIErrorInternal(err)
		return
	}
	if r == nil {
		ctx.APIErrorNotFound()
		return
	}
	if _, err := slithubTokenOf(ctx, r.TokenID); err != nil {
		ctx.APIErrorNotFound()
		return
	}
	restrictionJSON(ctx, r)
}

func slithubTokenOf(ctx *context.APIContext, id int64) (int64, error) {
	var uid int64
	has, err := db.GetEngine(ctx).Table("access_token").Where("id = ?", id).Cols("uid").Get(&uid)
	if err != nil || !has || uid != ctx.ContextUser.ID {
		return 0, errors.New("access token not found")
	}
	return uid, nil
}

// SetTokenRestriction sets or replaces the restriction of an access token
func SetTokenRestriction(ctx *context.APIContext) {
	// swagger:operation PUT /users/{username}/tokens/{id}/restriction user userSetTokenRestriction
	// ---
	// summary: Limit an access token to one owner and optionally to repositories of it
	// consumes:
	// - application/json
	// produces:
	// - application/json
	// parameters:
	// - name: username
	//   in: path
	//   type: string
	//   required: true
	// - name: id
	//   in: path
	//   type: integer
	//   format: int64
	//   required: true
	// - name: body
	//   in: body
	//   schema:
	//     "$ref": "#/definitions/SlithubTokenRestrictionOption"
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubTokenRestriction"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "422":
	//     "$ref": "#/responses/validationError"
	form := web.GetForm[*api.SlithubTokenRestrictionOption](ctx)
	r, err := slithub_token.SetRestriction(ctx, ctx.Doer, ctx.ContextUser, ctx.PathParamInt64("id"),
		slithub_token.SetRestrictionOptions{Owner: form.Owner, Repositories: form.Repositories})
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	restrictionJSON(ctx, r)
}

func resourceTokenJSON(v *slithub_token.ResourceTokenView) *api.SlithubResourceToken {
	mode, _ := slithub_token.RoleMode(v.Row.Role)
	return &api.SlithubResourceToken{ID: v.TokenID, Name: v.TokenName, Bot: v.Bot.Name, Role: v.Row.Role,
		AccessMode: mode.ToString(), ExpiresAt: v.ExpiresAt, Created: v.CreatedAt.UTC()}
}

func listResourceTokens(ctx *context.APIContext, kind string, repo *repo_model.Repository, org *organization.Organization) {
	opts := utils.GetListOptions(ctx)
	list, total, err := slithub_token.ListResourceTokens(ctx, ctx.Doer, kind, repo, org, opts)
	if err != nil {
		ctx.APIErrorAuto(err)
		return
	}
	out := make([]*api.SlithubResourceToken, 0, len(list))
	for _, v := range list {
		out = append(out, resourceTokenJSON(v))
	}
	ctx.SetLinkHeader(total, opts.PageSize)
	ctx.SetTotalCountHeader(total)
	ctx.JSON(http.StatusOK, out)
}

func createResourceToken(ctx *context.APIContext, kind string, repo *repo_model.Repository, org *organization.Organization) {
	form := web.GetForm[*api.SlithubCreateResourceTokenOption](ctx)
	res, err := slithub_credential.CreateResourceToken(ctx, ctx.Doer, slithub_token.ResourceTokenOptions{
		Kind: kind, Repo: repo, Org: org, Name: form.Name, Role: form.Role, ExpiresAt: form.ExpiresAt,
	})
	if err != nil {
		if nameRefused(err) {
			ctx.APIError(http.StatusUnprocessableEntity, err.Error())
			return
		}
		ctx.APIErrorAuto(err)
		return
	}
	out := &api.SlithubResourceToken{ID: res.Token.ID, Name: res.Token.Name, Bot: res.Bot.Name, Role: res.Row.Role,
		AccessMode: res.Mode.ToString(), Token: res.Token.Token, ExpiresAt: form.ExpiresAt, Created: res.Row.CreatedUnix.AsTime().UTC()}
	ctx.JSON(http.StatusCreated, out)
}

// ListRepoResourceTokens lists the project access tokens of a repository
func ListRepoResourceTokens(ctx *context.APIContext) {
	// swagger:operation GET /repos/{owner}/{repo}/access_tokens repository repoListResourceTokens
	// ---
	// summary: List the project access tokens of a repository (bot, role, name and expiry; never a value)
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
	//     "$ref": "#/responses/SlithubResourceTokenList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listResourceTokens(ctx, tokenscope.KindProject, ctx.Repo.Repository, nil)
}

// CreateRepoResourceToken creates a project access token
func CreateRepoResourceToken(ctx *context.APIContext) {
	// swagger:operation POST /repos/{owner}/{repo}/access_tokens repository repoCreateResourceToken
	// ---
	// summary: Create a project access token backed by a bot user with the chosen role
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
	//     "$ref": "#/definitions/SlithubCreateResourceTokenOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubResourceToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createResourceToken(ctx, tokenscope.KindProject, ctx.Repo.Repository, nil)
}

// ListOrgResourceTokens lists the group access tokens of an organisation
func ListOrgResourceTokens(ctx *context.APIContext) {
	// swagger:operation GET /orgs/{org}/access_tokens organization orgListResourceTokens
	// ---
	// summary: List the group access tokens of an organisation (bot, role, name and expiry; never a value)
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
	//     "$ref": "#/responses/SlithubResourceTokenList"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	listResourceTokens(ctx, tokenscope.KindGroup, nil, ctx.Org.Organization)
}

// CreateOrgResourceToken creates a group access token
func CreateOrgResourceToken(ctx *context.APIContext) {
	// swagger:operation POST /orgs/{org}/access_tokens organization orgCreateResourceToken
	// ---
	// summary: Create a group access token backed by a bot user with the chosen role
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
	//     "$ref": "#/definitions/SlithubCreateResourceTokenOption"
	// responses:
	//   "201":
	//     "$ref": "#/responses/SlithubResourceToken"
	//   "403":
	//     "$ref": "#/responses/forbidden"
	//   "404":
	//     "$ref": "#/responses/notFound"
	//   "409":
	//     "$ref": "#/responses/conflict"
	//   "422":
	//     "$ref": "#/responses/validationError"
	createResourceToken(ctx, tokenscope.KindGroup, nil, ctx.Org.Organization)
}
