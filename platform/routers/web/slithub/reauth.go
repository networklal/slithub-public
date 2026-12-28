// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/url"
	"time"

	"gitea.dev/modules/httplib"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_adminmode "gitea.dev/services/slithub/adminmode"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
)

const (
	tplReauth         templates.TplName = "slithub/auth/reauth"
	tplAdminTwoFactor templates.TplName = "slithub/auth/admin_two_factor"
)

// ReauthForm is the re-authentication form (F6 D12).
type ReauthForm struct {
	middleware.FormDefaultValidator
	Password   string `binding:"MaxSize(255)"`
	Passcode   string `binding:"MaxSize(6)"` // A-50: six is the TOTP passcode length (no column, no registry limit)
	RedirectTo string
}

// RequireRecentAuth lets a session with a recent proof through; a state-changing request (not GET or HEAD) extends
// it (A-43). Others go to /user/reauth (D2, D4).
func RequireRecentAuth(ctx *context.Context) {
	now := time.Now()
	if slithub_auth.IsRecent(ctx.Session, now) {
		if ctx.Req.Method == http.MethodGet || ctx.Req.Method == http.MethodHead {
			return
		}
		if err := slithub_auth.Touch(ctx.Session, now); err != nil {
			ctx.ServerError("slithub reauth touch", err)
		}
		return
	}
	target := setting.AppSubURL + "/"
	if ctx.Req.Method == http.MethodGet || ctx.Req.Method == http.MethodHead {
		target = ctx.Req.URL.RequestURI()
	} else if ref := ctx.Req.Referer(); ref != "" && httplib.IsCurrentGiteaSiteURL(ctx, ref) {
		if u, err := url.Parse(ref); err == nil {
			target = u.RequestURI()
		}
	}
	ctx.Redirect(setting.AppSubURL + "/user/reauth?redirect_to=" + url.QueryEscape(target))
}

// RequireAdminTwoFactor refuses administrator pages to an administrator without two-factor (D6).
func RequireAdminTwoFactor(ctx *context.Context) {
	need, err := slithub_auth.AdminNeedsTwoFactor(ctx, ctx.Doer)
	if err != nil {
		ctx.ServerError("slithub admin two-factor", err)
		return
	}
	if need {
		ctx.Data["Title"] = ctx.Tr("slithub.auth.admin_two_factor_title")
		ctx.HTML(http.StatusForbidden, tplAdminTwoFactor)
	}
}

func reauthData(ctx *context.Context, redirectTo string) bool {
	hasTOTP, err := slithub_auth.HasTOTP(ctx, ctx.Doer)
	if err != nil {
		ctx.ServerError("slithub reauth HasTOTP", err)
		return false
	}
	ctx.Data["Title"] = ctx.Tr("slithub.auth.reauth_title")
	ctx.Data["RedirectTo"] = redirectTo
	ctx.Data["HasTOTP"] = hasTOTP
	return true
}

// Reauth shows the "Confirm access" page (GET /user/reauth).
func Reauth(ctx *context.Context) {
	if reauthData(ctx, ctx.FormString("redirect_to")) {
		ctx.HTML(http.StatusOK, tplReauth)
	}
}

// ReauthPost checks the proof and returns to redirect_to (POST /user/reauth, D11, D12).
func ReauthPost(ctx *context.Context) {
	form := web.GetForm[*ReauthForm](ctx)
	if !reauthData(ctx, form.RedirectTo) {
		return
	}
	if ctx.HasError() || (form.Password == "" && form.Passcode == "") {
		ctx.Data["ReauthInvalid"] = true
		ctx.HTML(http.StatusUnprocessableEntity, tplReauth)
		return
	}
	if slithub_ratelimit.RespondWeb(ctx, slithub_ratelimit.CheckSignIn(ctx.RemoteAddr(), ctx.Doer.Name)) {
		return
	}
	ok, err := slithub_auth.Confirm(ctx, ctx.Doer, form.Password, form.Passcode)
	if err != nil {
		ctx.ServerError("slithub reauth confirm", err)
		return
	}
	if !ok {
		ctx.Data["ReauthFailed"] = true
		ctx.HTML(http.StatusOK, tplReauth)
		return
	}
	slithub_ratelimit.RefundSignIn(ctx.RemoteAddr(), ctx.Doer.Name)
	if err := slithub_auth.Touch(ctx.Session, time.Now()); err != nil {
		ctx.ServerError("slithub reauth touch", err)
		return
	}
	if err := slithub_adminmode.Enter(ctx, ctx.Doer, ctx.Session); err != nil { // BR-IAM-06-018
		ctx.ServerError("slithub admin session", err)
		return
	}
	ctx.RedirectToCurrentSite(form.RedirectTo, setting.AppSubURL+"/")
}
