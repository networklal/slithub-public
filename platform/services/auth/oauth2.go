// Copyright 2014 The Gogs Authors. All rights reserved.
// Copyright 2019 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	actions_model "gitea.dev/models/actions"
	auth_model "gitea.dev/models/auth"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/auth/httpauth"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"
	"gitea.dev/services/actions"
	"gitea.dev/services/oauth2_provider"

	slithub_oauthtoken_model "gitea.dev/models/slithub/oauthtoken" // slithub: BR-API-04-009
	slithub_tokenscope "gitea.dev/models/slithub/tokenscope"       // slithub: BR-IAM-03-020
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"     // slithub: BR-IAM-06-029
)

var _ Method = &OAuth2{}

// GetOAuthAccessTokenScopeAndUserID returns access token scope, user id and the
// grant the token was issued for.
func GetOAuthAccessTokenScopeAndUserID(ctx context.Context, accessToken string) (_ auth_model.AccessTokenScope, userID, grantID int64) {
	var accessTokenScope auth_model.AccessTokenScope
	if !setting.OAuth2.Enabled {
		return accessTokenScope, 0, 0
	}

	// JWT tokens require a ".", if the token isn't like that, return early
	if !strings.Contains(accessToken, ".") {
		return accessTokenScope, 0, 0
	}

	token, err := oauth2_provider.ParseToken(accessToken, oauth2_provider.DefaultSigningKey)
	if err != nil {
		log.Trace("oauth2.ParseToken: %v", err)
		return accessTokenScope, 0, 0
	}
	var grant *auth_model.OAuth2Grant
	if grant, err = auth_model.GetOAuth2GrantByID(ctx, token.GrantID); err != nil || grant == nil {
		return accessTokenScope, 0, 0
	}
	if token.Kind != oauth2_provider.KindAccessToken {
		return accessTokenScope, 0, 0
	}
	if token.ExpiresAt.Before(time.Now()) || token.IssuedAt.After(time.Now()) {
		return accessTokenScope, 0, 0
	}
	if !slithub_oauthtoken_model.Check(ctx, token.ID, grant.ID, true) { // slithub: BR-API-04-009
		return accessTokenScope, 0, 0 // slithub: BR-API-04-009
	} // slithub: BR-API-04-009
	accessTokenScope = oauth2_provider.GrantAdditionalScopes(grant.Scope)
	return accessTokenScope, grant.UserID, grant.ID
}

// CheckTaskIsRunning verifies that the TaskID corresponds to a running task
func CheckTaskIsRunning(ctx context.Context, taskID int64) bool {
	// Verify the task exists
	task, err := actions_model.GetTaskByID(ctx, taskID)
	if err != nil {
		return false
	}

	// Verify that it's running
	return task.Status == actions_model.StatusRunning
}

// OAuth2 implements the Auth interface and authenticates requests
// (API requests only) by looking for an OAuth token in query parameters or the
// "Authorization" header.
type OAuth2 struct{}

// Name represents the name of auth method
func (o *OAuth2) Name() string {
	return "oauth2"
}

// parseToken returns the token from request, and a boolean value
// representing whether the token exists or not
func parseToken(req *http.Request) (string, bool) {
	_ = req.ParseForm()
	if !setting.DisableQueryAuthToken {
		// Check token.
		if token := req.Form.Get("token"); token != "" {
			return token, true
		}
		// Check access token.
		if token := req.Form.Get("access_token"); token != "" {
			return token, true
		}
	} else if req.Form.Get("token") != "" || req.Form.Get("access_token") != "" {
		log.Warn("API token sent in query string but DISABLE_QUERY_AUTH_TOKEN=true")
	}

	// check header token
	if auHead := req.Header.Get("Authorization"); auHead != "" {
		parsed, ok := httpauth.ParseAuthorizationHeader(auHead)
		if ok && parsed.BearerToken != nil {
			return parsed.BearerToken.Token, true
		}
	}
	if t := req.Header.Get("PRIVATE-TOKEN"); t != "" { // slithub: BR-API-04-024
		return t, true // slithub: BR-API-04-024
	} // slithub: BR-API-04-024
	return "", false
}

// userFromToken returns the user corresponding to the OAuth token.
// It will set 'ApiTokenScope' to the scope of the access token (TODO: this behavior should be fixed, don't set ctx.Data)
func (o *OAuth2) userFromToken(ctx context.Context, tokenSHA string, store DataStore) (*user_model.User, error) {
	// Let's see if token is valid.
	if strings.Contains(tokenSHA, ".") {
		// First attempt to decode an actions JWT, returning the actions user
		if taskID, err := actions.TokenToTaskID(tokenSHA); err == nil {
			if CheckTaskIsRunning(ctx, taskID) {
				return user_model.NewActionsUserWithTaskID(taskID), nil
			}
		}

		// Otherwise, check if this is an OAuth access token
		accessTokenScope, uid, grantID := GetOAuthAccessTokenScopeAndUserID(ctx, tokenSHA)
		user, err := user_model.GetUserByID(ctx, uid)
		if err != nil || !user.IsIndividual() {
			return nil, err
		}
		if mErr := slithub_tokenscope.ManagedError(ctx, user); mErr != nil { // slithub: BR-IAM-03-020
			return nil, ErrUserAuthMessage(mErr.Error()) // slithub: BR-IAM-03-020
		} // slithub: BR-IAM-03-020
		store.GetData()["ApiTokenScope"] = accessTokenScope
		setAuthCredential(store, credentialOAuth2Grant, grantID)
		return user, nil
	}
	t, err := auth_model.GetAccessTokenBySHA(ctx, tokenSHA)
	if err != nil {
		if errors.Is(err, util.ErrNotExist) {
			// check task token
			if task, err := actions_model.GetRunningTaskByToken(ctx, tokenSHA); err == nil {
				log.Trace("Basic Authorization: Valid AccessToken for task[%d]", task.ID)
				return user_model.NewActionsUserWithTaskID(task.ID), nil
			}
		}
		return nil, err
	}
	u, err := user_model.GetUserByID(ctx, t.UID) // slithub: BR-IAM-03-020
	if err != nil {                              // slithub: BR-IAM-03-020
		return nil, err // slithub: BR-IAM-03-020
	} // slithub: BR-IAM-03-020
	if mErr := slithub_tokenscope.ManagedError(ctx, u); mErr != nil { // slithub: BR-IAM-03-020
		return nil, ErrUserAuthMessage(mErr.Error()) // slithub: BR-IAM-03-020
	} // slithub: BR-IAM-03-020

	t.UpdatedUnix = timeutil.TimeStampNow()
	if err = auth_model.UpdateAccessToken(ctx, t); err != nil {
		log.Error("UpdateAccessToken: %v", err)
	}
	store.GetData()["ApiTokenScope"] = t.Scope
	setAuthCredential(store, credentialAccessToken, t.ID)
	return u, nil // slithub: BR-IAM-03-020
}

// Verify extracts the user ID from the OAuth token in the query parameters
// or the "Authorization" header and returns the corresponding user object for that ID.
// If verification is successful returns an existing user object.
// Returns nil if verification fails.
func (o *OAuth2) Verify(req *http.Request, w http.ResponseWriter, store DataStore, sess SessionStore) (*user_model.User, error) {
	token, ok := parseToken(req)
	if !ok {
		return nil, nil //nolint:nilnil // the auth method is not applicable
	}

	user, err := o.userFromToken(req.Context(), token, store)
	if err != nil && !errors.Is(err, util.ErrNotExist) {
		log.Error("userFromToken: %v", err) // the callers might ignore the error, so log it here
	}
	if err == nil && user != nil { // slithub: BR-IAM-03-020
		if mErr := slithub_tokenscope.ManagedError(req.Context(), user); mErr != nil { // slithub: BR-IAM-03-020
			return nil, ErrUserAuthMessage(mErr.Error()) // slithub: BR-IAM-03-020
		} // slithub: BR-IAM-03-020
	} // slithub: BR-IAM-03-020
	if err == nil && user != nil && slithub_ssoenforce.RevokedToken(req.Context(), store.GetData()) { // slithub: BR-IAM-06-029
		return nil, ErrUserAuthMessage(slithub_ssoenforce.RevokedMessage) // slithub: BR-IAM-06-029
	} // slithub: BR-IAM-06-029
	return user, err
}
