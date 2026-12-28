// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	slithub_identity_model "gitea.dev/models/slithub/identity"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/util"
	"gitea.dev/modules/web"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_credential "gitea.dev/services/slithub/credential"
	slithub_identity "gitea.dev/services/slithub/identity"
	slithub_ratelimit "gitea.dev/services/slithub/ratelimit"
)

const tplGitSession templates.TplName = "slithub/user/git_session"

const dateLayout = "2006-01-02"

// IdentitySettingsForm is the identity section of /-/admin/config/settings (BR-ADMIN-01-012, -020).
type IdentitySettingsForm struct {
	middleware.FormDefaultValidator
	UserCap              string `form:"user_cap" binding:"MaxSize(20)"`
	RememberMe           bool   `form:"remember_me"`
	GitTwofactorRequired bool   `form:"git_twofactor_required"`
	GitSessionMinutes    string `form:"git_session_minutes" binding:"MaxSize(20)"`
}

// IdentitySettingsData fills the identity section of the administrator settings page.
func IdentitySettingsData(ctx *context.Context) {
	ctx.Data["SlithubIdentity"] = slithub_identity.CurrentSettings()
}

func parseOptionalInt(s string) (*int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil, err
	}
	return &n, nil
}

// IdentitySettingsPost saves the identity section (POST /-/admin/config/settings/identity).
func IdentitySettingsPost(ctx *context.Context) {
	form := web.GetForm[*IdentitySettingsForm](ctx)
	back := setting.AppSubURL + "/-/admin/config/settings"
	if ctx.HasError() {
		ctx.Flash.Error(ctx.Tr("slithub.identity.invalid", ctx.GetErrMsg()))
		ctx.Redirect(back)
		return
	}
	in := slithub_identity.SettingsInput{RememberMe: form.RememberMe, GitTwofactor: form.GitTwofactorRequired}
	var err error
	if in.UserCap, err = parseOptionalInt(form.UserCap); err != nil {
		ctx.Flash.Error(ctx.Tr("slithub.identity.invalid", registry.KeySignupUserCap+": rule type: a whole number is required"))
		ctx.Redirect(back)
		return
	}
	if in.GitTwofactorMinutes, err = parseOptionalInt(form.GitSessionMinutes); err != nil {
		ctx.Flash.Error(ctx.Tr("slithub.identity.invalid", registry.KeySessionGitTwofactorMinutes+": rule type: a whole number is required"))
		ctx.Redirect(back)
		return
	}
	if err := slithub_identity.SaveSettings(ctx, ctx.Doer, in); err != nil {
		if errors.Is(err, util.ErrUnprocessableContent) || errors.Is(err, util.ErrPermissionDenied) {
			ctx.Flash.Error(ctx.Tr("slithub.identity.invalid", err.Error()))
			ctx.Redirect(back)
			return
		}
		ctx.ServerError("slithub SaveSettings", err)
		return
	}
	ctx.Flash.Success(ctx.Tr("slithub.identity.saved"))
	ctx.Redirect(back)
}

// CapOverwrites returns the creation overwrite of a sign-up held back by the user cap, else nil (BR-ADMIN-01-012).
func CapOverwrites(ctx *context.Context) *user_model.CreateUserOverwriteOptions {
	o := slithub_identity.Overwrites(ctx)
	if o != nil {
		ctx.Data["SlithubCapHeld"] = true
	}
	return o
}

// HoldForCap records a sign-up the cap made inactive and reports true, so the caller shows the approval prompt.
func HoldForCap(ctx *context.Context, u *user_model.User) bool {
	if held, _ := ctx.Data["SlithubCapHeld"].(bool); !held || u.IsActive {
		return false
	}
	slithub_identity.HoldSignup(ctx, u)
	return true
}

// AddUserIdentities puts u's linked identities on the administrator user page (BR-ADMIN-01-016 #5).
func AddUserIdentities(ctx *context.Context, u *user_model.User) bool {
	ids, err := slithub_identity.LinkedIdentities(ctx, ctx.Doer, u)
	if err != nil {
		ctx.ServerError("slithub LinkedIdentities", err)
		return false
	}
	ctx.Data["SlithubIdentities"] = ids
	return true
}

// FlashProviderControlled flashes the refusal of a manual administrator change and redirects (BR-ADMIN-01-030 #5).
func FlashProviderControlled(ctx *context.Context, u *user_model.User, link string) {
	name, err := slithub_identity_model.ProviderSourceName(ctx, u)
	if err != nil {
		ctx.ServerError("slithub ProviderSourceName", err)
		return
	}
	ctx.Flash.Error(ctx.Tr("slithub.identity.admin_provider_controlled", name))
	ctx.Redirect(link)
}

// ParseExpiry reads a date field (2006-01-02) as the end of that day UTC; nil when empty or malformed.
func ParseExpiry(s string) *time.Time {
	d, err := time.Parse(dateLayout, strings.TrimSpace(s))
	if err != nil {
		return nil
	}
	end := d.UTC().Add(24*time.Hour - time.Second)
	return &end
}

// FormExpiry reads the expiry field of the web token and key forms (X4-15): empty is no expiry; a value that is not
// YYYY-MM-DD answers 422 naming the rule and returns false.
func FormExpiry(ctx *context.Context, s string) (*time.Time, bool) {
	if strings.TrimSpace(s) == "" {
		return nil, true
	}
	t := ParseExpiry(s)
	if t == nil {
		ctx.HTTPError(http.StatusUnprocessableEntity, ctx.Locale.TrString("slithub.identity.expiry_format"))
		return nil, false
	}
	return t, true
}

// KeyExpiryDefault is the proposed SSH key expiry: today UTC plus ssh.key_max_lifetime_days minus 1, "" without
// a lifetime cap (BR-ADMIN-01-023 #4).
func KeyExpiryDefault() string {
	n := registry.Int(registry.KeySSHKeyMaxLifetimeDays, registry.Scope{Kind: registry.ScopeInstance})
	if n <= 0 {
		return ""
	}
	return time.Now().UTC().AddDate(0, 0, int(n-1)).Format(dateLayout)
}

// CredentialRefused flashes a refused token or key (rule text) and redirects to link; false for other errors.
func CredentialRefused(ctx *context.Context, err error, link string) bool {
	if !errors.Is(err, util.ErrUnprocessableContent) && !errors.Is(err, util.ErrPermissionDenied) {
		return false
	}
	ctx.Flash.Error(ctx.Tr("slithub.identity.credential_refused", err.Error()))
	ctx.Redirect(link)
	return true
}

// GitSessionForm is the Git session form (BR-ADMIN-01-020 #3).
type GitSessionForm struct {
	middleware.FormDefaultValidator
	Passcode string `binding:"Required;MaxSize(6)"` // A-50: six is the TOTP passcode length (no column, no registry limit)
}

// GitSession shows the Git session page (GET /user/settings/security/git_session).
func GitSession(ctx *context.Context) {
	end, err := slithub_identity.GitSessionEnd(ctx, ctx.Doer)
	if err != nil {
		ctx.ServerError("slithub GitSessionEnd", err)
		return
	}
	ctx.Data["Title"] = ctx.Tr("slithub.identity.git_session_title")
	ctx.Data["PageIsSettingsSecurity"] = true
	ctx.Data["SlithubGitSessionMinutes"] = slithub_identity.GitSessionMinutes()
	if end.After(time.Now()) {
		ctx.Data["SlithubGitSessionEnd"] = end.UTC().Format(time.RFC3339)
	}
	ctx.HTML(http.StatusOK, tplGitSession)
}

// GitSessionPost verifies an authenticator code and starts the Git session.
func GitSessionPost(ctx *context.Context) {
	form := web.GetForm[*GitSessionForm](ctx)
	link := setting.AppSubURL + "/user/settings/security/git_session"
	if ctx.HasError() {
		ctx.Flash.Error(ctx.GetErrMsg())
		ctx.Redirect(link)
		return
	}
	if slithub_ratelimit.RespondWeb(ctx, slithub_ratelimit.CheckSignIn(ctx.RemoteAddr(), ctx.Doer.Name)) {
		return
	}
	if err := slithub_identity.VerifyGitSession(ctx, ctx.Doer, form.Passcode); err != nil {
		if errors.Is(err, util.ErrUnprocessableContent) {
			ctx.Flash.Error(ctx.Tr("slithub.identity.git_session_failed"))
			ctx.Redirect(link)
			return
		}
		ctx.ServerError("slithub VerifyGitSession", err)
		return
	}
	slithub_ratelimit.RefundSignIn(ctx.RemoteAddr(), ctx.Doer.Name)
	ctx.Redirect(link)
}

// WithSignInLimit runs a password or code check of the signed-in doer under F7's signin bucket (X4-09): a bucket
// with no token left refuses before the check, which takes a token; a passed check, a last-factor refusal and a
// not-found refusal give the token back (X4-09); a wrong proof or another error keeps it. Callers: the security key
// removal (X4-23) and the password form (X4-26).
func WithSignInLimit(ctx *context.Context, check func() (bool, error)) (bool, error) {
	if err := slithub_ratelimit.CheckSignIn(ctx.RemoteAddr(), ctx.Doer.Name); err != nil {
		return false, err
	}
	ok, err := check()
	if ok || errors.Is(err, slithub_auth.ErrLastFactorRequired) || errors.Is(err, util.ErrNotExist) {
		slithub_ratelimit.RefundSignIn(ctx.RemoteAddr(), ctx.Doer.Name)
	}
	return ok, err
}

// TokenExpiryHelp states the expiry rule in force for new access tokens of owner beside the expiry field
// (BR-ADMIN-01-021 #7); display only, the creation check stays in the credential service.
func TokenExpiryHelp(ctx *context.Context, owner *user_model.User) string {
	required, maxDays, err := slithub_credential.ExpiryRule(ctx, owner.ID)
	if err != nil {
		log.Error("slithub: expiry rule of %d: %v", owner.ID, err)
		return ""
	}
	parts := []string{ctx.Locale.TrString("slithub.identity.expiry_help_optional")}
	if required {
		parts[0] = ctx.Locale.TrString("slithub.identity.expiry_help_required")
	}
	if maxDays > 0 {
		parts = append(parts, ctx.Locale.TrString("slithub.identity.expiry_help_max", maxDays))
	}
	if !required {
		if maxDays > 0 {
			parts = append(parts, ctx.Locale.TrString("slithub.identity.expiry_help_aged", maxDays))
		} else {
			parts = append(parts, ctx.Locale.TrString("slithub.identity.expiry_help_none"))
		}
	}
	return strings.Join(parts, " ")
}
