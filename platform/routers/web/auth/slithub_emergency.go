// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth // slithub: BR-IAM-03-023

import (
	"errors"
	"net/http"

	"gitea.dev/models/auth"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/services/context"
	"gitea.dev/services/forms"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	slithub_recovery "gitea.dev/services/slithub/recovery"
	slithub_signin "gitea.dev/services/slithub/signin"
)

const tplEmergencySignIn templates.TplName = "slithub/auth/emergency_signin"

// emergencyOrigin refuses cross-origin posts here, because the signed-out /user group skips the site-wide check.
var emergencyOrigin = http.NewCrossOriginProtection()

// EmergencySignIn serves GET and POST /user/login/recovery (contract X17p, U-38): the setup account signs in with a
// recovery code while the ordinary password form is off. Only the request body is read and nothing submitted is
// rendered or logged; every refusal is the generic EmergencyError.
func EmergencySignIn(ctx *context.Context) {
	if slithub_signin.PasswordFormEnabled() { // the ordinary form takes codes then (S46 Reading (g))
		ctx.NotFound(nil)
		return
	}
	ctx.Resp.Header().Set("Cache-Control", "no-store")
	if ctx.Req.Method == http.MethodPost {
		if err := emergencyOrigin.Check(ctx.Req); err != nil {
			ctx.HTTPError(http.StatusForbidden)
			return
		}
	}
	if ctx.Req.URL.RawQuery != "" {
		ctx.HTTPError(http.StatusBadRequest)
		return
	}

	prepareCommonAuthPageData(ctx, CommonAuthOptions{
		EnableCaptcha: setting.Service.EnableCaptcha && setting.Service.RequireCaptchaForLogin,
	})
	ctx.Data["Title"] = ctx.Tr("slithub.recovery.emergency_title")
	ctx.Data["SignInLink"] = setting.AppSubURL + "/user/login/recovery"
	if ctx.Req.Method != http.MethodPost {
		ctx.HTML(http.StatusOK, tplEmergencySignIn)
		return
	}

	form := &forms.SignInForm{UserName: ctx.Req.PostFormValue("user_name"), Password: ctx.Req.PostFormValue("password")}
	if form.UserName == "" || form.Password == "" || len(form.UserName) > 254 || len(form.Password) > 255 { // the SignInForm binding rules
		emergencyRefused(ctx)
		return
	}
	if setting.Service.EnableCaptcha && setting.Service.RequireCaptchaForLogin {
		context.VerifyCaptcha(ctx, tplEmergencySignIn, nil) // nil: the template gets Flash.Error, never the submitted values
		if ctx.Written() {
			return
		}
	}

	addr := ctx.RemoteAddr()
	if slithub_ratelimit.RespondWeb(ctx, slithub_ratelimit.CheckSignIn(addr, form.UserName)) {
		return
	}
	u, err := slithub_recovery.EmergencySignIn(ctx, addr, form.UserName, form.Password)
	if slithub_ratelimit.RespondWeb(ctx, err) {
		return
	}
	if errors.Is(err, util.ErrInvalidArgument) {
		emergencyRefused(ctx)
		return
	} else if err != nil {
		ctx.ServerError("EmergencySignIn", err)
		return
	}
	slithub_ratelimit.RefundSignIn(addr, form.UserName)

	// the ordinary steps after a password, with remember off and no source-based skip of an enrolled second factor
	hasTwoFactor, err := auth.HasTwoFactorOrWebAuthn(ctx, u.ID)
	if err != nil {
		ctx.ServerError("HasTwoFactorOrWebAuthn", err)
		return
	}
	if hasTwoFactor {
		handleTwoFactorRequired(ctx, u, false, nil)
		return
	}
	handleSignIn(ctx, u, false)
}

func emergencyRefused(ctx *context.Context) {
	ctx.Data["EmergencyError"] = true
	ctx.HTML(http.StatusOK, tplEmergencySignIn)
}
