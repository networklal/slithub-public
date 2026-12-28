// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-API-04-009

import (
	"gitea.dev/services/context"
	"gitea.dev/services/oauth2_provider"
	slithub_oauthtoken "gitea.dev/services/slithub/oauthtoken"
)

// Wiring of the S20 provider hooks (contract X10b items 6, 7, 13): the rules live in services/slithub/oauthtoken;
// this file sits in package auth only because it calls the unexported error responders of oauth2_provider.go (A-47).

// slithubAppScope applies the application's scope list to *scope (authorize GET and consent POST); false when it
// wrote the refusal.
func slithubAppScope(ctx *context.Context, appID int64, scope *string, state, redirectURI string) bool {
	effective, refusal, err := slithub_oauthtoken.CheckAppScope(ctx, appID, *scope)
	if err != nil {
		handleServerError(ctx, state, redirectURI)
		return false
	}
	if refusal != "" {
		handleAuthorizeError(ctx, AuthorizeError{ErrorCode: ErrorCodeInvalidScope, ErrorDescription: refusal, State: state}, redirectURI)
		return false
	}
	*scope = effective
	return true
}

// slithubRefuseQuerySecret refuses a client_secret or code_verifier in the query string; true when it wrote the
// refusal.
func slithubRefuseQuerySecret(ctx *context.Context) bool {
	if !slithub_oauthtoken.SecretInQuery(ctx.Req) {
		return false
	}
	handleAccessTokenError(ctx, oauth2_provider.AccessTokenError{
		ErrorCode:        oauth2_provider.AccessTokenErrorCodeInvalidRequest,
		ErrorDescription: "oauth: rule client_auth: client_secret and code_verifier are refused in the query string",
	})
	return true
}
