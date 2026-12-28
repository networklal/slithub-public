// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"

	auth_model "gitea.dev/models/auth"
	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
)

const tplWebauthnDelete templates.TplName = "slithub/user/webauthn_delete"

// WebauthnDeleteForm confirms removing a security key (X4-23, BR-IAM-01-023).
type WebauthnDeleteForm struct {
	middleware.FormDefaultValidator
	ID       int64
	Password string `binding:"MaxSize(255)"`
	Passcode string `binding:"MaxSize(6)"` // A-50: six is the TOTP passcode length (no column, no registry limit)
	Confirm  bool
}

const securityLink = "/user/settings/security"

func refuseLastFactor(ctx *context.Context, jsonRedirect bool) {
	ctx.Flash.Error(ctx.Tr("slithub.auth.webauthn_last_factor_refused"))
	if jsonRedirect {
		ctx.JSONRedirect(setting.AppSubURL + securityLink)
		return
	}
	ctx.Redirect(setting.AppSubURL + securityLink)
}

// webauthnDeleteData loads the doer's key id for the page; false when it answered (404 or error).
func webauthnDeleteData(ctx *context.Context, id int64) bool {
	if user_model.IsFeatureDisabledWithLoginType(ctx.Doer, setting.UserFeatureManageMFA) {
		ctx.NotFound(nil)
		return false
	}
	cred, err := auth_model.GetWebAuthnCredentialByID(ctx, id)
	if auth_model.IsErrWebAuthnCredentialNotExist(err) || (err == nil && cred.UserID != ctx.Doer.ID) {
		ctx.NotFound(nil)
		return false
	} else if err != nil {
		ctx.ServerError("GetWebAuthnCredentialByID", err)
		return false
	}
	hasTOTP, err := slithub_auth.HasTOTP(ctx, ctx.Doer)
	if err != nil {
		ctx.ServerError("slithub HasTOTP", err)
		return false
	}
	ctx.Data["Title"] = ctx.Tr("slithub.auth.webauthn_delete_title")
	ctx.Data["PageIsSettingsSecurity"] = true
	ctx.Data["HasTOTP"] = hasTOTP
	ctx.Data["CredentialID"] = cred.ID
	ctx.Data["CredentialName"] = cred.Name
	return true
}

// WebauthnDelete shows the confirmation page (GET /user/settings/security/webauthn/delete?id=).
func WebauthnDelete(ctx *context.Context) {
	if webauthnDeleteData(ctx, ctx.FormInt64("id")) {
		ctx.HTML(http.StatusOK, tplWebauthnDelete)
	}
}

// lastFactorRequired reports whether removing a key of the doer would remove the last factor under the requirement.
func lastFactorRequired(ctx *context.Context) (bool, error) {
	if !slithub_signin_model.TwoFactorRequired(ctx, ctx.Doer) {
		return false, nil
	}
	totp, err := slithub_auth.HasTOTP(ctx, ctx.Doer)
	if err != nil || totp {
		return false, err
	}
	creds, err := auth_model.GetWebAuthnCredentialsByUID(ctx, ctx.Doer.ID)
	return len(creds) == 1, err
}

// WebauthnDeletePost removes a security key after a password or code proof (X4-23, BR-IAM-01-023 #1, #2). The
// upstream modal posts without confirm: it is refused for the last factor, else sent to the confirmation page.
func WebauthnDeletePost(ctx *context.Context) {
	form := web.GetForm[*WebauthnDeleteForm](ctx)
	// The upstream link-action posts an empty body with the id in the query only; read it as upstream did.
	if id := ctx.FormInt64("id"); id != 0 {
		form.ID = id
	}
	if !form.Confirm {
		if !webauthnDeleteData(ctx, form.ID) {
			return
		}
		if last, err := lastFactorRequired(ctx); err != nil {
			ctx.ServerError("slithub last factor", err)
		} else if last {
			refuseLastFactor(ctx, true)
		} else {
			ctx.JSONRedirect(setting.AppSubURL + securityLink + "/webauthn/delete?id=" + strconv.FormatInt(form.ID, 10))
		}
		return
	}
	if !webauthnDeleteData(ctx, form.ID) {
		return
	}
	if ctx.HasError() || (form.Password == "" && form.Passcode == "") {
		ctx.Data["DeleteInvalid"] = true
		ctx.HTML(http.StatusUnprocessableEntity, tplWebauthnDelete)
		return
	}
	ok, err := WithSignInLimit(ctx, func() (bool, error) {
		return slithub_auth.DeleteWebAuthnCredential(ctx, ctx.Doer, form.ID, form.Password, form.Passcode)
	})
	switch {
	case slithub_ratelimit.RespondWeb(ctx, err):
		return
	case errors.Is(err, slithub_auth.ErrLastFactorRequired):
		refuseLastFactor(ctx, false)
		return
	case errors.Is(err, util.ErrNotExist):
		ctx.NotFound(nil)
		return
	case err != nil:
		ctx.ServerError("slithub DeleteWebAuthnCredential", err)
		return
	case !ok:
		ctx.Data["DeleteFailed"] = true
		ctx.HTML(http.StatusOK, tplWebauthnDelete)
		return
	}
	has, err := auth_model.HasTwoFactorOrWebAuthn(ctx, ctx.Doer.ID)
	if err != nil {
		ctx.ServerError("HasTwoFactorOrWebAuthn", err)
		return
	}
	if !has {
		if err := ctx.Session.Set(session.KeyUserHasTwoFactorAuth, false); err != nil {
			ctx.ServerError("session", err)
			return
		}
	}
	ctx.Flash.Success(ctx.Tr("slithub.auth.webauthn_key_deleted"))
	ctx.Redirect(setting.AppSubURL + securityLink)
}
