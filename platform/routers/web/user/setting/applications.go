// Copyright 2014 The Gogs Authors. All rights reserved.
// Copyright 2018 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"net/http"
	"strings"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	slithub_web "gitea.dev/routers/web/slithub" // slithub: BR-ADMIN-01-021
	"gitea.dev/services/audit"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	slithub_credential "gitea.dev/services/slithub/credential" // slithub: BR-ADMIN-01-021
	slithub_token "gitea.dev/services/slithub/token"           // slithub: BR-IAM-05-005
)

const (
	tplSettingsApplications templates.TplName = "user/settings/applications"
	tplAccessTokens         templates.TplName = "shared/user/access_tokens"
)

// Applications render manage access token page
func Applications(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("settings.applications")
	ctx.Data["PageIsSettingsApplications"] = true

	loadApplicationsData(ctx)

	ctx.HTML(http.StatusOK, tplSettingsApplications)
}

type AccessTokensPanel struct {
	Tokens          []*auth_model.AccessToken
	ScopeCategories []string
	ScopePublicOnly auth_model.AccessTokenScope
	Link            string
	IsBot           bool
	NewTokenValue   string
	Slithub         map[int64]*slithub_token.View // slithub: BR-IAM-05-005
	SlithubRestriction *slithub_token.Choices // slithub: BR-IAM-05-003
	SlithubSSO         *slithub_web.SSOAuthView // slithub: BR-IAM-03-008
	SlithubExpiryHelp  string                   // slithub: BR-ADMIN-01-021
}

func NewAccessTokensPanel(ctx *context.Context, owner *user_model.User, link string) *AccessTokensPanel {
	tokens, err := db.Find[auth_model.AccessToken](ctx, auth_model.ListAccessTokensOptions{UserID: owner.ID})
	if err != nil {
		ctx.ServerError("ListAccessTokens", err)
		return nil
	}
	panel := &AccessTokensPanel{
		Tokens:          tokens,
		ScopeCategories: auth_model.GetAccessTokenCategories(),
		ScopePublicOnly: auth_model.AccessTokenScopePublicOnly,
		Link:            link,
		IsBot:           owner.IsTypeBot(),
	}
	panel.Slithub = slithub_token.Views(ctx, tokens) // slithub: BR-IAM-05-005
	panel.SlithubRestriction = slithub_token.RestrictionChoices(ctx, owner) // slithub: BR-IAM-05-003
	panel.SlithubExpiryHelp = slithub_web.TokenExpiryHelp(ctx, owner)       // slithub: BR-ADMIN-01-021
	if owner.ID == ctx.Doer.ID {                                             // slithub: BR-IAM-03-008
		panel.SlithubSSO = slithub_web.SSOAuthData(ctx) // slithub: BR-IAM-03-008
	} // slithub: BR-IAM-03-008
	if !owner.IsAdmin {
		panel.ScopeCategories = util.SliceRemoveAll(panel.ScopeCategories, "admin")
	}
	return panel
}

// CreateAccessToken handles the panel's create form, which posts to the panel link
func CreateAccessToken(ctx *context.Context, owner *user_model.User) {
	form := context.GetFetchActionForm[*forms.NewAccessTokenForm](ctx)
	if form == nil {
		return
	}

	_ = ctx.Req.ParseForm()
	var scopeNames []string
	const accessTokenScopePrefix = "scope-"
	for k, v := range ctx.Req.Form {
		if strings.HasPrefix(k, accessTokenScopePrefix) {
			scopeNames = append(scopeNames, v...)
		}
	}
	rawScopeNames := scopeNames                                                      // slithub: BR-IAM-05-003
	scopeNames, restriction, ok := slithub_web.TokenRestrictionForm(ctx, owner, scopeNames) // slithub: BR-IAM-05-003
	if !ok {                                                                          // slithub: BR-IAM-05-003
		return // slithub: BR-IAM-05-003
	} // slithub: BR-IAM-05-003

	scope, err := auth_model.AccessTokenScope(strings.Join(scopeNames, ",")).Normalize()
	if err != nil {
		ctx.ServerError("GetScope", err)
		return
	}
	if !scope.HasPermissionScope() {
		ctx.JSONError(ctx.Tr("settings.at_least_one_permission"))
		return
	}

	t := &auth_model.AccessToken{
		UID:   owner.ID,
		Name:  form.Name,
		Scope: scope,
	}

	exist, err := auth_model.AccessTokenByNameExists(ctx, t)
	if err != nil {
		ctx.ServerError("AccessTokenByNameExists", err)
		return
	}
	if exist {
		ctx.JSONErrorWithField(ctx.Tr("settings.generate_token_name_duplicate", t.Name), "name")
		return
	}

	// a token-authenticated request must not mint a token with a broader scope than its own, nor
	// drop the public-only restriction. Web routes accept basic-auth PATs/OAuth tokens too, so this
	// must mirror the REST API guard in routers/api/v1/user/app.go.
	apiTokenScope, hasApiTokenScope := ctx.Data["ApiTokenScope"].(auth_model.AccessTokenScope)
	if hasApiTokenScope {
		hasScope, err := apiTokenScope.CanCreateChildScope(t.Scope)
		if err != nil {
			ctx.ServerError("CanCreateChildScope", err)
			return
		}
		if !hasScope {
			ctx.HTTPError(http.StatusForbidden, "cannot create an access token with a broader scope than the authenticating token")
			return
		}
		if t.Scope, err = t.Scope.EnforcePublicOnlyFrom(apiTokenScope); err != nil {
			ctx.ServerError("EnforcePublicOnlyFrom", err)
			return
		}
	}

	expiry, ok := slithub_web.FormExpiry(ctx, form.ExpiresAt) // slithub: BR-ADMIN-01-021
	if !ok {                                                  // slithub: BR-ADMIN-01-021
		return // slithub: BR-ADMIN-01-021
	} // slithub: BR-ADMIN-01-021
	if err := slithub_token.CheckGrant(ctx, owner, rawScopeNames); err != nil { // slithub: BR-IAM-05-003
		ctx.JSONError(err.Error()) // slithub: BR-IAM-05-003
		return // slithub: BR-IAM-05-003
	} // slithub: BR-IAM-05-003
	if err := slithub_credential.NewRestrictedAccessToken(ctx, ctx.Doer, t, expiry, form.Description, restriction); err != nil { // slithub: BR-ADMIN-01-021, BR-IAM-05-002, BR-IAM-05-003
		if slithub_web.CredentialRefused(ctx, err, ctx.Link) { // slithub: BR-ADMIN-01-021
			return // slithub: BR-ADMIN-01-021
		} // slithub: BR-ADMIN-01-021
		ctx.ServerError("NewAccessToken", err)
		return
	}

	audit.Record(ctx, audit_model.UserAccessTokenAdd, owner, "token", t.Name, "token_scope", t.Scope)

	panel := NewAccessTokensPanel(ctx, owner, ctx.Link)
	if ctx.Written() {
		return
	}
	panel.NewTokenValue = t.Token
	if err := ctx.Render.HTML(ctx.Resp, http.StatusOK, tplAccessTokens, panel, ctx.TemplateContext); err != nil {
		ctx.ServerError("Render", err)
	}
}

// ApplicationsPost response for add user's access token
func ApplicationsPost(ctx *context.Context) {
	CreateAccessToken(ctx, ctx.Doer)
}

// DeleteApplication response for delete user access token
func DeleteApplication(ctx *context.Context) {
	DeleteAccessToken(ctx, ctx.Doer)
}

func DeleteAccessToken(ctx *context.Context, owner *user_model.User) {
	t, err := auth_model.GetAccessTokenByID(ctx, ctx.FormInt64("id"), owner.ID)
	if err != nil {
		ctx.Flash.Error("GetAccessTokenByID: " + err.Error())
	} else if err := slithub_token.Revoke(ctx, ctx.Doer, t); err != nil { // slithub: BR-IAM-05-005
		ctx.Flash.Error("DeleteAccessTokenByID: " + err.Error())
	} else {
		// audit.Record UserAccessTokenRemove is replaced by token_revoke (kept record) // slithub: BR-IAM-05-005

		ctx.Flash.Success(ctx.Tr("settings.delete_token_success"))
	}

	ctx.JSONRedirect("")
}

// RegenerateAccessToken response for regenerating a user's access token
func RegenerateAccessToken(ctx *context.Context) {
	t, err := slithub_token.Rotate(ctx, ctx.Doer, ctx.Doer.ID, ctx.FormInt64("id")) // slithub: BR-IAM-05-005
	if err != nil {
		if slithub_web.CredentialRefused(ctx, err, ctx.Link) { // slithub: BR-IAM-05-005
			return // slithub: BR-IAM-05-005
		} // slithub: BR-IAM-05-005
		ctx.ServerError("RegenerateAccessToken", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("settings.generate_token_success"))
	ctx.Flash.Info(t.Token)
	ctx.JSONRedirect(setting.AppSubURL + "/user/settings/applications")
}

func loadApplicationsData(ctx *context.Context) {
	ctx.Data["AccessTokens"] = NewAccessTokensPanel(ctx, ctx.Doer, ctx.Link)
	if ctx.Written() {
		return
	}
	ctx.Data["EnableOAuth2"] = setting.OAuth2.Enabled

	if setting.OAuth2.Enabled {
		var err error
		ctx.Data["Applications"], err = db.Find[auth_model.OAuth2Application](ctx, auth_model.FindOAuth2ApplicationsOptions{
			OwnerID: ctx.Doer.ID,
		})
		if err != nil {
			ctx.ServerError("GetOAuth2ApplicationsByUserID", err)
			return
		}
		ctx.Data["Grants"], err = auth_model.GetOAuth2GrantsByUserID(ctx, ctx.Doer.ID)
		if err != nil {
			ctx.ServerError("GetOAuth2GrantsByUserID", err)
			return
		}
	}
}
