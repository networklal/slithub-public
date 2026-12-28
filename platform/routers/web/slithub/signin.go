// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"

	"gitea.dev/models/db"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
	slithub_signin "gitea.dev/services/slithub/signin"
)

const tplTwoFactorDisable templates.TplName = "slithub/user/twofactor_disable"

// DisableTwoFactorForm confirms disabling two-factor (S4 D7, F6 D12 formats).
type DisableTwoFactorForm struct {
	middleware.FormDefaultValidator
	Password string `binding:"MaxSize(255)"`
	Passcode string `binding:"MaxSize(6)"` // A-50: six is the TOTP passcode length (no column, no registry limit)
	Confirm  bool
}

// twoFactorDisableGate answers 404 without the MFA feature and refuses under the requirement; true when done.
func twoFactorDisableGate(ctx *context.Context) bool {
	if user_model.IsFeatureDisabledWithLoginType(ctx.Doer, setting.UserFeatureManageMFA) {
		ctx.NotFound(nil)
		return true
	}
	if slithub_signin_model.TwoFactorRequired(ctx, ctx.Doer) {
		ctx.Flash.Error(ctx.Tr("slithub.auth.twofactor_disable_refused"))
		ctx.Redirect(setting.AppSubURL + "/user/settings/security")
		return true
	}
	return false
}

func twoFactorDisableData(ctx *context.Context) bool {
	hasTOTP, err := slithub_auth.HasTOTP(ctx, ctx.Doer)
	if err != nil {
		ctx.ServerError("slithub HasTOTP", err)
		return false
	}
	ctx.Data["Title"] = ctx.Tr("slithub.auth.twofactor_disable_title")
	ctx.Data["PageIsSettingsSecurity"] = true
	ctx.Data["HasTOTP"] = hasTOTP
	return true
}

// DisableTwoFactor shows the confirmation form (GET /user/settings/security/two_factor/disable, BR-IAM-01-023).
func DisableTwoFactor(ctx *context.Context) {
	if twoFactorDisableGate(ctx) || !twoFactorDisableData(ctx) {
		return
	}
	ctx.HTML(http.StatusOK, tplTwoFactorDisable)
}

// DisableTwoFactorPost asks for a proof every time and disables two-factor (BR-IAM-01-023 #1, #2).
func DisableTwoFactorPost(ctx *context.Context) {
	if twoFactorDisableGate(ctx) {
		return
	}
	form := web.GetForm[*DisableTwoFactorForm](ctx)
	if !form.Confirm {
		ctx.Redirect(setting.AppSubURL + "/user/settings/security/two_factor/disable")
		return
	}
	if !twoFactorDisableData(ctx) {
		return
	}
	if ctx.HasError() || (form.Password == "" && form.Passcode == "") {
		ctx.Data["DisableInvalid"] = true
		ctx.HTML(http.StatusUnprocessableEntity, tplTwoFactorDisable)
		return
	}
	if slithub_ratelimit.RespondWeb(ctx, slithub_ratelimit.CheckSignIn(ctx.RemoteAddr(), ctx.Doer.Name)) {
		return
	}
	ok, err := slithub_auth.DisableTwoFactor(ctx, ctx.Doer, form.Password, form.Passcode)
	if errors.Is(err, slithub_auth.ErrTwoFactorRequired) {
		twoFactorDisableGate(ctx)
		return
	} else if err != nil {
		ctx.ServerError("slithub DisableTwoFactor", err)
		return
	}
	if !ok {
		ctx.Data["DisableFailed"] = true
		ctx.HTML(http.StatusOK, tplTwoFactorDisable)
		return
	}
	slithub_ratelimit.RefundSignIn(ctx.RemoteAddr(), ctx.Doer.Name)
	ctx.Flash.Success(ctx.Tr("settings.twofa_disabled"))
	ctx.Redirect(setting.AppSubURL + "/user/settings/security")
}

// SessionsData fills the "Active sessions" list of /user/settings/security (BR-IAM-01-028 #1).
func SessionsData(ctx *context.Context) {
	if ctx.Written() || ctx.Doer == nil {
		return
	}
	var current int64
	if ctx.Session != nil {
		current, _ = ctx.Session.Get(session.KeySlithubSessionID).(int64)
	}
	list, _, err := slithub_signin.ListSessions(ctx, ctx.Doer, current, db.ListOptions{})
	if err != nil {
		ctx.ServerError("slithub ListSessions", err)
		return
	}
	ctx.Data["SlithubSessions"] = list
}

// RevokeSession revokes one of the doer's sessions (POST /user/settings/security/sessions/{id}/revoke).
func RevokeSession(ctx *context.Context) {
	err := slithub_signin.RevokeSession(ctx, ctx.Doer, ctx.PathParamInt64("id"))
	if errors.Is(err, util.ErrNotExist) {
		ctx.NotFound(nil)
		return
	} else if err != nil {
		ctx.ServerError("slithub RevokeSession", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.session.revoked"))
	ctx.Redirect(setting.AppSubURL + "/user/settings/security")
}

// SigninSettingsForm is the "Sign-in and two-factor" section of /-/admin/config/settings (S4 section 5).
type SigninSettingsForm struct {
	middleware.FormDefaultValidator
	PasswordSignin    bool   `form:"password_signin"`
	PasskeySignin     bool   `form:"passkey_signin"`
	FederatedBlocked  bool   `form:"federated_password_blocked"`
	TwofactorRequired string `form:"twofactor_required" binding:"MaxSize(20)"`
	GraceHours        string `form:"twofactor_grace_hours" binding:"MaxSize(20)"`
	LockoutAttempts   string `form:"lockout_attempts" binding:"MaxSize(20)"`
	LockoutMinutes    string `form:"lockout_minutes" binding:"MaxSize(20)"`
	SessionMax        string `form:"session_max" binding:"MaxSize(20)"`
}

// SigninSettingsData fills the sign-in section of the administrator settings page.
func SigninSettingsData(ctx *context.Context) {
	ctx.Data["SlithubSignin"] = slithub_auth.LoadSigninSettings()
}

// SigninSettingsPost saves the sign-in section (POST /-/admin/config/settings/signin).
func SigninSettingsPost(ctx *context.Context) {
	form := web.GetForm[*SigninSettingsForm](ctx)
	back := setting.AppSubURL + "/-/admin/config/settings"
	in := slithub_auth.LoadSigninSettings()
	in.PasswordSignin, in.PasskeySignin, in.FederatedBlocked = form.PasswordSignin, form.PasskeySignin, form.FederatedBlocked
	if form.TwofactorRequired != "" {
		in.TwofactorRequired = form.TwofactorRequired
	}
	for _, f := range []struct {
		key string
		s   string
		dst *int64
	}{
		{registry.KeyAuthTwofactorGraceHours, form.GraceHours, &in.GraceHours},
		{registry.KeyAuthLockoutAttempts, form.LockoutAttempts, &in.LockoutAttempts},
		{registry.KeyAuthLockoutMinutes, form.LockoutMinutes, &in.LockoutMinutes},
		{registry.KeySessionMaxPerUser, form.SessionMax, &in.SessionMax},
	} {
		n, err := parseOptionalInt(f.s)
		if err != nil {
			ctx.Flash.Error(ctx.Tr("slithub.signin.invalid", f.key+": rule type: a whole number is required"))
			ctx.Redirect(back)
			return
		}
		if n != nil {
			*f.dst = *n
		}
	}
	if err := slithub_auth.SaveSigninSettings(ctx, ctx.Doer, in); err != nil {
		if errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrPermissionDenied) {
			ctx.Flash.Error(ctx.Tr("slithub.signin.invalid", err.Error()))
			ctx.Redirect(back)
			return
		}
		ctx.ServerError("slithub SaveSigninSettings", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.signin.saved"))
	ctx.Redirect(back)
}
