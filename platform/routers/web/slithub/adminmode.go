// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	slithub_adminmode_model "gitea.dev/models/slithub/adminmode"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	"gitea.dev/services/oauth2_provider"
	slithub_adminmode "gitea.dev/services/slithub/adminmode"
)

const tplAdminMode templates.TplName = "slithub/user/admin_mode"

// RedirectLockedAdmin sends a locked administrator from an admin page to /user/reauth (4.5, D7); false when the
// request is not locked (the upstream 403 follows).
func RedirectLockedAdmin(ctx *context.Context) bool {
	if locked, _ := ctx.Data[slithub_adminmode.DataLocked].(bool); !locked {
		return false
	}
	target := setting.AppSubURL + "/-/admin"
	if ctx.Req.Method == http.MethodGet || ctx.Req.Method == http.MethodHead {
		target = ctx.Req.URL.RequestURI()
	}
	ctx.Redirect(setting.AppSubURL + "/user/reauth?redirect_to=" + url.QueryEscape(target))
	return true
}

// RefuseLockedAdminGrant answers 403 to an OAuth2 grant with an admin scope from a locked request (4.9, D10).
func RefuseLockedAdminGrant(ctx *context.Context, scope string) bool {
	if err := slithub_adminmode.RefuseAdminScope(ctx, ctx.Doer, oauth2_provider.GrantAdditionalScopes(scope)); err != nil {
		ctx.HTTPError(http.StatusForbidden, err.Error())
		return true
	}
	return false
}

// AdminModeSettings shows the administrator mode page (GET /user/settings/admin_mode, 4.7).
func AdminModeSettings(ctx *context.Context) {
	if is, _ := ctx.Data[slithub_adminmode.DataSiteAdmin].(bool); !is {
		ctx.NotFound(nil)
		return
	}
	on, err := slithub_adminmode_model.ModeEnabled(ctx, ctx.Doer.ID)
	if err != nil {
		ctx.ServerError("slithub adminmode.ModeEnabled", err)
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.adminmode.title")
	ctx.Data["PageIsSettingsAdminMode"] = true
	ctx.Data["SlithubAdminModeEnabled"] = on
	if sid, ok := ctx.Session.Get(session.KeySlithubSessionID).(int64); ok && on {
		started, has, err := slithub_adminmode_model.SessionStart(ctx, ctx.Doer.ID, sid)
		if err != nil {
			ctx.ServerError("slithub adminmode.SessionStart", err)
			return
		}
		if has && slithub_adminmode_model.IsOpen(started, time.Now()) {
			ctx.Data["SlithubAdminSessionEnd"] = time.Unix(started, 0).Add(slithub_adminmode_model.SessionLifetime)
		}
	}
	ctx.HTML(http.StatusOK, tplAdminMode)
}

// AdminModeSettingsPost turns administrator mode on or off (POST /user/settings/admin_mode, 4.7).
func AdminModeSettingsPost(ctx *context.Context) {
	link := setting.AppSubURL + "/user/settings/admin_mode"
	err := slithub_adminmode.SetMode(ctx, ctx.Doer, ctx.FormBool("enabled"), slithub_adminmode.MayLeave(ctx.Base))
	var e *slithub_adminmode.Error
	switch {
	case err == nil:
		ctx.Flash.Success(ctx.Tr("slithub.adminmode.saved"))
	case errors.As(err, &e):
		ctx.Flash.Error(e.Error())
	default:
		ctx.ServerError("slithub adminmode.SetMode", err)
		return
	}
	ctx.Redirect(link)
}
