// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package identity holds the sign-up cap, remember-me, the identity settings, linked identities, the site
// administrator role and the Git session for SSH (contract S1, BR-ADMIN-01-012, -016, -020, -030).
package identity

import (
	"context"
	"net/http"
	"strings"
	"time"

	asymkey_model "gitea.dev/models/asymkey"
	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_identity_model "gitea.dev/models/slithub/identity"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	"gitea.dev/services/slithub/adminflag"
	slithub_audit "gitea.dev/services/slithub/audit"
	slithub_auth "gitea.dev/services/slithub/auth"
	slithub_setting "gitea.dev/services/slithub/setting"
)

var (
	ActionUserApprove = audit_model.Define("user_approve", "Approved a pending account.")
	ActionUserPromote = adminflag.ActionUserPromote // X4-41: defined in services/slithub/adminflag
	ActionUserDemote  = adminflag.ActionUserDemote
)

var instance = registry.Scope{Kind: registry.ScopeInstance}

func init() {
	slithub_setting.OnChange(registry.KeySignupUserCap, onCapChange)
}

// OverCap reports whether the user cap is set and the active individual users reach it (BR-ADMIN-01-012).
func OverCap(ctx context.Context) bool {
	limit := registry.Int(registry.KeySignupUserCap, instance)
	return limit > 0 && user_model.CountUsers(ctx, &user_model.CountUserFilter{IsActive: optional.Some(true)}) >= limit
}

// Overwrites makes a new self-service sign-up inactive while the cap is reached, else nil.
func Overwrites(ctx context.Context) *user_model.CreateUserOverwriteOptions {
	if !OverCap(ctx) {
		return nil
	}
	return &user_model.CreateUserOverwriteOptions{IsActive: optional.Some(false)}
}

// HoldSignup records u as held back by the cap; an error is logged and u stays pending.
func HoldSignup(ctx context.Context, u *user_model.User) {
	if err := slithub_identity_model.HoldSignup(ctx, u.ID); err != nil {
		log.Error("slithub HoldSignup %d: %v", u.ID, err)
	}
}

func positive(v any) bool {
	n, ok := v.(int64)
	return ok && n > 0
}

// onCapChange approves the cap-held sign-ups when the cap goes from a value above 0 to none or 0.
func onCapChange(ctx context.Context, doer *user_model.User, before, after any) error {
	if !positive(before) || positive(after) {
		return nil
	}
	ids, err := slithub_identity_model.HeldSignups(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		u := &user_model.User{ID: id, IsActive: true}
		if err := user_model.UpdateUserCols(ctx, u, "is_active"); err != nil {
			return err
		}
		if err := slithub_audit.RecordTx(ctx, doer, ActionUserApprove, audit.ScopeFromUserID(ctx, id),
			map[string]any{"active": false}, map[string]any{"active": true}); err != nil {
			return err
		}
	}
	return slithub_identity_model.ClearHeldSignups(ctx)
}

// RememberAllowed reports whether the sign-in form offers remember-me (BR-ADMIN-01-020 #2).
func RememberAllowed() bool {
	return registry.Bool(registry.KeySessionRememberMeEnabled, instance)
}

// Remember is the posted remember flag, false while remember-me is off.
func Remember(posted bool) bool {
	return posted && RememberAllowed()
}

// Settings are the values of the identity section of the administrator settings page.
type Settings struct {
	UserCap             int64
	RememberMe          bool
	GitTwofactor        bool
	GitTwofactorMinutes int64
}

// CurrentSettings returns the effective values.
func CurrentSettings() Settings {
	return Settings{
		UserCap:             registry.Int(registry.KeySignupUserCap, instance),
		RememberMe:          RememberAllowed(),
		GitTwofactor:        registry.Bool(registry.KeySessionGitTwofactorRequired, instance),
		GitTwofactorMinutes: registry.Int(registry.KeySessionGitTwofactorMinutes, instance),
	}
}

// SettingsInput is a posted identity settings form; a nil cap is the empty field (no cap), a nil minutes is
// left unchanged.
type SettingsInput struct {
	UserCap             *int64
	RememberMe          bool
	GitTwofactor        bool
	GitTwofactorMinutes *int64
}

// SaveSettings stores the changed values through F3 (audited setting_set/setting_unset).
func SaveSettings(ctx context.Context, doer *user_model.User, in SettingsInput) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	cur := CurrentSettings()
	values := map[string]any{}
	if in.UserCap != nil && *in.UserCap != cur.UserCap {
		values[registry.KeySignupUserCap] = *in.UserCap
	}
	if in.RememberMe != cur.RememberMe {
		values[registry.KeySessionRememberMeEnabled] = in.RememberMe
	}
	if in.GitTwofactor != cur.GitTwofactor {
		values[registry.KeySessionGitTwofactorRequired] = in.GitTwofactor
	}
	if in.GitTwofactorMinutes != nil && *in.GitTwofactorMinutes != cur.GitTwofactorMinutes {
		values[registry.KeySessionGitTwofactorMinutes] = *in.GitTwofactorMinutes
	}
	var unset []string
	if in.UserCap == nil && registry.Resolve(registry.KeySignupUserCap, instance).Source != registry.SourceDefault {
		unset = []string{registry.KeySignupUserCap}
	}
	return slithub_setting.SetManyAs(ctx, doer, slithub_setting.ScopeInstance(), values, unset) // X4-17, X4-28
}

// Identity is one linked external identity of a user (BR-ADMIN-01-016 #5); login tokens are never read into it.
type Identity struct {
	SourceName string
	Email      string
	Name       string
	Username   string // the provider's user name (preferred_username), shown next to the external name
	ExternalID string
}

// LinkedIdentities lists u's external identities for a site administrator.
func LinkedIdentities(ctx context.Context, doer, u *user_model.User) ([]*Identity, error) {
	if doer == nil || !doer.IsAdmin {
		return nil, util.ErrPermissionDenied
	}
	rows, err := db.Find[user_model.ExternalLoginUser](ctx, user_model.FindExternalUserOptions{UserID: u.ID})
	if err != nil {
		return nil, err
	}
	res := make([]*Identity, 0, len(rows))
	for _, r := range rows {
		name := ""
		if src, err := auth_model.GetSourceByID(ctx, r.LoginSourceID); err == nil {
			name = src.Name
		} else if !auth_model.IsErrSourceNotExist(err) {
			return nil, err
		}
		res = append(res, &Identity{SourceName: name, Email: r.Email, Name: r.Name, Username: r.NickName, ExternalID: r.ExternalID})
	}
	return res, nil
}

// SetSiteAdmin grants or removes u's site administrator flag; doer is a site administrator or the CLI user
// (BR-ADMIN-01-030 #3, #4). A signed-in doer is read again under the administrator lock (contract X17f 4.2).
func SetSiteAdmin(ctx context.Context, doer, u *user_model.User, admin bool) error {
	if doer == nil || (!doer.IsAdmin && doer.ID != user_model.CliUserID) {
		return util.ErrPermissionDenied
	}
	if admin && u.IsTypeBot() {
		return user_model.ErrBotCanNotBeAdmin
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := adminflag.Lock(ctx); err != nil {
			return err
		}
		if doer.ID != user_model.CliUserID { // the shell user has no account
			if _, err := adminflag.FreshActor(ctx, doer); err != nil {
				return err
			}
		}
		return adminflag.Apply(ctx, doer, u, admin, false)
	})
}

// SetSiteAdminByName is SetSiteAdmin for the user named name (the shell commands promote and demote, A-47).
func SetSiteAdminByName(ctx context.Context, doer *user_model.User, name string, admin bool) (*user_model.User, error) {
	u, err := user_model.GetUserByName(ctx, name)
	if err != nil {
		return nil, err
	}
	return u, SetSiteAdmin(ctx, doer, u, admin)
}

// GitSessionMinutes is the length of a Git session.
func GitSessionMinutes() int64 {
	return registry.Int(registry.KeySessionGitTwofactorMinutes, instance)
}

// GitSessionEnd is the end of doer's Git session, zero when there is none.
func GitSessionEnd(ctx context.Context, doer *user_model.User) (time.Time, error) {
	row, err := slithub_identity_model.GetGitSession(ctx, doer.ID)
	if err != nil || row == nil {
		return time.Time{}, err
	}
	return row.VerifiedUnix.AsTime().Add(time.Duration(GitSessionMinutes()) * time.Minute), nil
}

// VerifyGitSession starts doer's Git session after a valid authenticator code (BR-ADMIN-01-020 #3).
func VerifyGitSession(ctx context.Context, doer *user_model.User, passcode string) error {
	has, err := slithub_auth.HasTOTP(ctx, doer)
	if err != nil {
		return err
	}
	if !has {
		return util.ErrorWrap(util.ErrUnprocessableContent, "passcode: rule enrolled: enrol an authenticator first")
	}
	ok, err := slithub_auth.Confirm(ctx, doer, "", passcode)
	if err != nil {
		return err
	}
	if !ok {
		return util.ErrorWrap(util.ErrUnprocessableContent, "passcode: rule totp: the code is not valid")
	}
	return slithub_identity_model.TouchGitSession(ctx, doer.ID)
}

// PrivateContext is the part of the private (SSH) request context RefuseGitSession writes to.
type PrivateContext interface {
	context.Context
	PrivateUserErrorf(status int, format string, args ...any)
	PrivateInternalErrorf(format string, args ...any)
}

// NeedsGitSession reports whether a Git over SSH request of u with key is refused for a missing or lapsed session.
func NeedsGitSession(ctx context.Context, key *asymkey_model.PublicKey, u *user_model.User) (bool, error) {
	if key.Type == asymkey_model.KeyTypeDeploy || !registry.Bool(registry.KeySessionGitTwofactorRequired, instance) {
		return false, nil
	}
	has, err := slithub_auth.HasTOTP(ctx, u)
	if err != nil || !has {
		return false, err
	}
	end, err := GitSessionEnd(ctx, u)
	if err != nil {
		return false, err
	}
	return end.IsZero() || !end.After(time.Now()), nil
}

// RefuseGitSession writes the refusal and returns true when NeedsGitSession holds.
func RefuseGitSession(ctx PrivateContext, key *asymkey_model.PublicKey, u *user_model.User) bool {
	need, err := NeedsGitSession(ctx, key, u)
	if err != nil {
		ctx.PrivateInternalErrorf("Unable to check the Git session of %s: %v", u.Name, err)
		return true
	}
	if need {
		ctx.PrivateUserErrorf(http.StatusForbidden, "two-factor verification required for Git over SSH: verify at %s/user/settings/security/git_session", strings.TrimSuffix(setting.AppURL, "/"))
	}
	return need
}
