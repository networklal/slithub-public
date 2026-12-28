// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"

	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_erasure "gitea.dev/services/slithub/erasure"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_token "gitea.dev/services/slithub/token"
)

const tplServiceAccounts templates.TplName = "slithub/admin/service_accounts"

var instanceScope = registry.Scope{Kind: registry.ScopeInstance}

// TokenSettings is the "Access tokens" section of /-/admin/config/settings (BR-IAM-05-007 #3).
type TokenSettings struct {
	ExpiryRequired    bool
	MaxLifetimeDays   int64
	SAMaxLifetimeDays int64
	SANoExpiry        bool
	OwnerCreate       bool
}

func currentTokenSettings() TokenSettings {
	return TokenSettings{
		ExpiryRequired:    registry.Bool(registry.KeyTokenExpiryRequired, instanceScope),
		MaxLifetimeDays:   registry.Int(registry.KeyTokenMaxLifetimeDays, instanceScope),
		SAMaxLifetimeDays: registry.Int(registry.KeyTokenSAMaxLifetimeDays, instanceScope),
		SANoExpiry:        registry.Bool(registry.KeyServiceAccountTokenNoExpiry, instanceScope),
		OwnerCreate:       registry.Bool(registry.KeyServiceAccountOwnerCreate, instanceScope),
	}
}

// TokenSettingsForm is the posted section.
type TokenSettingsForm struct {
	middleware.FormDefaultValidator
	ExpiryRequired    bool   `form:"expiry_required"`
	MaxLifetimeDays   string `form:"max_lifetime_days" binding:"MaxSize(20)"`
	SAMaxLifetimeDays string `form:"sa_max_lifetime_days" binding:"MaxSize(20)"`
	SANoExpiry        bool   `form:"sa_no_expiry"`
	OwnerCreate       bool   `form:"owner_create"`
}

// TokenSettingsData fills the section.
func TokenSettingsData(ctx *context.Context) {
	ctx.Data["SlithubTokens"] = currentTokenSettings()
}

// TokenSettingsPost saves the changed values with setting.SetMany (POST /-/admin/config/settings/tokens).
func TokenSettingsPost(ctx *context.Context) {
	form := web.GetForm[*TokenSettingsForm](ctx)
	back := setting.AppSubURL + "/-/admin/config/settings"
	if ctx.HasError() {
		ctx.Flash.Error(ctx.Tr("slithub.token.invalid", ctx.GetErrMsg()))
		ctx.Redirect(back)
		return
	}
	cur := currentTokenSettings()
	values := map[string]any{}
	for _, f := range []struct {
		key string
		in  string
		cur int64
	}{
		{registry.KeyTokenMaxLifetimeDays, form.MaxLifetimeDays, cur.MaxLifetimeDays},
		{registry.KeyTokenSAMaxLifetimeDays, form.SAMaxLifetimeDays, cur.SAMaxLifetimeDays},
	} {
		n, err := strconv.ParseInt(f.in, 10, 64)
		if err != nil {
			ctx.Flash.Error(ctx.Tr("slithub.token.invalid", f.key+": rule type: a whole number is required"))
			ctx.Redirect(back)
			return
		}
		if n != f.cur {
			values[f.key] = n
		}
	}
	for key, pair := range map[string][2]bool{
		registry.KeyTokenExpiryRequired:         {form.ExpiryRequired, cur.ExpiryRequired},
		registry.KeyServiceAccountTokenNoExpiry: {form.SANoExpiry, cur.SANoExpiry},
		registry.KeyServiceAccountOwnerCreate:   {form.OwnerCreate, cur.OwnerCreate},
	} {
		if pair[0] != pair[1] {
			values[key] = pair[0]
		}
	}
	if err := slithub_setting.SetMany(ctx, ctx.Doer, slithub_setting.ScopeInstance(), values); err != nil {
		if errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrInvalidArgument) {
			ctx.Flash.Error(ctx.Tr("slithub.token.invalid", err.Error()))
			ctx.Redirect(back)
			return
		}
		ctx.ServerError("slithub SetMany", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.token.saved"))
	ctx.Redirect(back)
}

// AdminRotateBotToken rotates a token of a bot or service account (POST /-/admin/users/{userid}/access_tokens/regenerate).
func AdminRotateBotToken(ctx *context.Context) {
	back := setting.AppSubURL + "/-/admin/users/" + strconv.FormatInt(ctx.PathParamInt64("userid"), 10)
	u, err := user_model.GetUserByID(ctx, ctx.PathParamInt64("userid"))
	if err != nil {
		ctx.NotFoundOrServerError("GetUserByID", user_model.IsErrUserNotExist, err)
		return
	}
	if !u.IsTypeBot() {
		ctx.Flash.Error(ctx.Tr("slithub.token.bot_token_only"))
		ctx.JSONRedirect(back)
		return
	}
	t, err := slithub_token.Rotate(ctx, ctx.Doer, u.ID, ctx.FormInt64("id"))
	if err != nil {
		if errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrNotExist) || errors.Is(err, util.ErrPermissionDenied) {
			ctx.Flash.Error(err.Error())
			ctx.JSONRedirect(back)
			return
		}
		ctx.ServerError("slithub Rotate", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("settings.generate_token_success"))
	ctx.Flash.Info(t.Token)
	ctx.JSONRedirect(back)
}

// ServiceAccountForm is the create form of /-/admin/service_accounts.
type ServiceAccountForm struct {
	middleware.FormDefaultValidator
	Name   string `form:"name" binding:"Required;MaxSize(40)"`
	Level  string `form:"level" binding:"MaxSize(16)"`
	Target string `form:"target" binding:"MaxSize(255)"`
}

// ServiceAccountRenameForm renames one account.
type ServiceAccountRenameForm struct {
	middleware.FormDefaultValidator
	Name string `form:"name" binding:"Required;MaxSize(40)"`
}

const serviceAccountsLink = "/-/admin/service_accounts"

// ServiceAccounts lists service accounts with the create, rename and delete forms (GET /-/admin/service_accounts).
func ServiceAccounts(ctx *context.Context) {
	ctx.Data["Title"] = ctx.Tr("slithub.token.sa_title")
	ctx.Data["PageIsAdminSlithubServiceAccounts"] = true
	page := max(ctx.FormInt("page"), 1)
	list, total, err := slithub_token.ListServiceAccounts(ctx, ctx.Doer, 0, db.ListOptions{Page: page, PageSize: setting.UI.Admin.UserPagingNum})
	if err != nil {
		ctx.ServerError("ListServiceAccounts", err)
		return
	}
	ctx.Data["ServiceAccounts"] = list
	ctx.Data["Page"] = context.NewPagerBuilder(ctx).TotalCount(total).PerPageLimit(setting.UI.Admin.UserPagingNum).CurPage(page).Build()
	ctx.HTML(http.StatusOK, tplServiceAccounts)
}

func serviceAccountRefused(ctx *context.Context, err error) bool {
	if errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrPermissionDenied) || errors.Is(err, util.ErrNotExist) ||
		errors.Is(err, util.ErrInvalidArgument) || errors.Is(err, util.ErrAlreadyExist) || slithub_erasure.IsRefusal(err) ||
		user_model.IsErrUserAlreadyExist(err) || user_model.IsErrEmailAlreadyUsed(err) ||
		db.IsErrNameReserved(err) || db.IsErrNameCharsNotAllowed(err) || db.IsErrNamePatternNotAllowed(err) {
		ctx.Flash.Error(err.Error())
		ctx.Redirect(setting.AppSubURL + serviceAccountsLink)
		return true
	}
	return false
}

// ServiceAccountsPost creates a service account; the target is an organisation name or owner/name.
func ServiceAccountsPost(ctx *context.Context) {
	form := web.GetForm[*ServiceAccountForm](ctx)
	if ctx.HasError() {
		ctx.Flash.Error(ctx.GetErrMsg())
		ctx.Redirect(setting.AppSubURL + serviceAccountsLink)
		return
	}
	opts := slithub_token.CreateServiceAccountOptions{Name: form.Name, Level: form.Level}
	switch form.Level {
	case "org":
		opts.Org = form.Target
	case "repo":
		opts.Repo = form.Target
	}
	if _, err := slithub_token.CreateServiceAccount(ctx, ctx.Doer, opts); err != nil {
		if !serviceAccountRefused(ctx, err) {
			ctx.ServerError("CreateServiceAccount", err)
		}
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.token.sa_created"))
	ctx.Redirect(setting.AppSubURL + serviceAccountsLink)
}

// ServiceAccountRenamePost renames one account (POST /-/admin/service_accounts/{username}/rename).
func ServiceAccountRenamePost(ctx *context.Context) {
	form := web.GetForm[*ServiceAccountRenameForm](ctx)
	if ctx.HasError() {
		ctx.Flash.Error(ctx.GetErrMsg())
		ctx.Redirect(setting.AppSubURL + serviceAccountsLink)
		return
	}
	u, _, err := slithub_token.GetServiceAccount(ctx, ctx.PathParam("username"), 0)
	if err == nil {
		err = slithub_token.RenameServiceAccount(ctx, ctx.Doer, u, form.Name)
	}
	if err != nil {
		if !serviceAccountRefused(ctx, err) {
			ctx.ServerError("RenameServiceAccount", err)
		}
		return
	}
	ctx.Redirect(setting.AppSubURL + serviceAccountsLink)
}

// ServiceAccountDeletePost deletes one account (POST /-/admin/service_accounts/{username}/delete).
func ServiceAccountDeletePost(ctx *context.Context) {
	u, _, err := slithub_token.GetServiceAccount(ctx, ctx.PathParam("username"), 0)
	if err == nil {
		err = slithub_token.DeleteServiceAccount(ctx, ctx.Doer, u, ctx.FormBool("remove_contributions"))
	}
	if err != nil {
		if !serviceAccountRefused(ctx, err) {
			ctx.ServerError("DeleteServiceAccount", err)
		}
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.token.sa_deleted"))
	ctx.Redirect(setting.AppSubURL + serviceAccountsLink)
}
