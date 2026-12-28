// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/url"

	"gitea.dev/models/auth"
	"gitea.dev/modules/auth/httpauth"
	"gitea.dev/modules/log"
	"gitea.dev/services/context"
	"gitea.dev/services/oauth2_provider"
	slithub_oauthtoken "gitea.dev/services/slithub/oauthtoken"
)

func revokeError(ctx *context.Context, status int, code oauth2_provider.AccessTokenErrorCode, desc string) {
	if status == http.StatusUnauthorized {
		ctx.Resp.Header().Set("WWW-Authenticate", `Basic realm="Gitea OAuth2"`)
	}
	ctx.JSON(status, oauth2_provider.AccessTokenError{ErrorCode: code, ErrorDescription: desc})
}

// RevokeOAuth is the token revocation endpoint POST /login/oauth/revoke (RFC 7009, contract S20, BR-API-04-013 #1).
// The client authenticates as at the token endpoint; an unknown, foreign or malformed token answers 200.
func RevokeOAuth(ctx *context.Context) {
	if slithub_oauthtoken.SecretInBodyAndHeader(ctx.Req) {
		revokeError(ctx, http.StatusBadRequest, oauth2_provider.AccessTokenErrorCodeInvalidRequest,
			"oauth: rule client_auth: send the client secret in the body or in a Basic header, never both")
		return
	}
	clientID, clientSecret := ctx.Req.PostFormValue("client_id"), ctx.Req.PostFormValue("client_secret")
	if parsed, _ := httpauth.ParseAuthorizationHeader(ctx.Req.Header.Get("Authorization")); parsed.BasicAuth != nil {
		id, errID := url.QueryUnescape(parsed.BasicAuth.Username)
		secret, errSecret := url.QueryUnescape(parsed.BasicAuth.Password)
		if errID != nil || errSecret != nil || (clientID != "" && clientID != id) {
			revokeError(ctx, http.StatusBadRequest, oauth2_provider.AccessTokenErrorCodeInvalidRequest, "oauth: rule client_auth: cannot parse basic auth header")
			return
		}
		clientID, clientSecret = id, secret
	}
	app, err := auth.GetOAuth2ApplicationByClientID(ctx, clientID)
	if err != nil && !auth.IsErrOauthClientIDInvalid(err) {
		log.Error("revoke: client lookup: %v", err)
		ctx.HTTPError(http.StatusInternalServerError)
		return
	}
	if err != nil || (app.ConfidentialClient && !app.ValidateClientSecret([]byte(clientSecret))) {
		revokeError(ctx, http.StatusUnauthorized, oauth2_provider.AccessTokenErrorCodeInvalidClient, "oauth: rule client_auth: client authentication failed")
		return
	}
	raw := ctx.Req.PostFormValue("token")
	if raw == "" {
		revokeError(ctx, http.StatusBadRequest, oauth2_provider.AccessTokenErrorCodeInvalidRequest, "oauth: rule token: token is required")
		return
	}
	t, err := oauth2_provider.ParseToken(raw, oauth2_provider.DefaultSigningKey)
	if err != nil {
		ctx.Status(http.StatusOK)
		return
	}
	if err := slithub_oauthtoken.RevokeByClient(ctx, app, t.GrantID, t.ID); err != nil {
		log.Error("revoke: %v", err)
		ctx.HTTPError(http.StatusInternalServerError)
		return
	}
	ctx.Status(http.StatusOK)
}
