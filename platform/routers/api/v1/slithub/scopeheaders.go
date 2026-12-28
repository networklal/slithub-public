// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"strings"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/context"
	slithub_oauthtoken "gitea.dev/services/slithub/oauthtoken"
)

// Scope header names (contract S20, BR-API-04-028).
const (
	HeaderOAuthScopes         = "X-OAuth-Scopes"
	HeaderAcceptedOAuthScopes = "X-Accepted-OAuth-Scopes"
)

func joinScopes(scopes []string) string { return strings.Join(scopes, ", ") }

// SetScopeHeaders sends the token's scopes and the scopes the route accepts for this method.
func SetScopeHeaders(ctx *context.APIContext, scope auth_model.AccessTokenScope, accepted []auth_model.AccessTokenScope) {
	acc := make([]string, 0, len(accepted))
	for _, s := range accepted {
		acc = append(acc, string(s))
	}
	h := ctx.Resp.Header()
	h.Set(HeaderOAuthScopes, joinScopes(scope.StringSlice()))
	h.Set(HeaderAcceptedOAuthScopes, joinScopes(acc))
}

// GetOAuthScopes publishes the OAuth scope catalogue
func GetOAuthScopes(ctx *context.APIContext) {
	// swagger:operation GET /settings/oauth_scopes settings getOAuthScopes
	// ---
	// summary: Get the scopes an OAuth2 application may request
	// produces:
	// - application/json
	// responses:
	//   "200":
	//     "$ref": "#/responses/SlithubOAuthScopes"
	ctx.JSON(http.StatusOK, &api.SlithubOAuthScopes{Scopes: slithub_oauthtoken.Catalogue()})
}

// PublicScopeCatalogue reports an anonymous GET of the scope catalogue, which stays public under REQUIRE_SIGNIN_VIEW
// (contract S20 section 4: public instance facts, read by clients before they hold a token).
func PublicScopeCatalogue(ctx *context.APIContext) bool {
	return !ctx.IsSigned && ctx.Req.Method == http.MethodGet && ctx.Req.URL.Path == setting.AppSubURL+"/api/v1/settings/oauth_scopes"
}
