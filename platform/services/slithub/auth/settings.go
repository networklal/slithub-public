// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package auth

import (
	"context"

	slithub_signin_model "gitea.dev/models/slithub/signin"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
)

func init() {
	slithub_setting.OnChange(registry.KeyAuthTwofactorRequired, func(ctx context.Context, _ *user_model.User, _, _ any) error {
		return slithub_signin_model.ResetGrace(ctx)
	})
}

// SigninSettings are the values of the "Sign-in and two-factor" section of /-/admin/config/settings (S4).
type SigninSettings struct {
	PasswordSignin, PasskeySignin, FederatedBlocked         bool
	TwofactorRequired                                       string
	GraceHours, LockoutAttempts, LockoutMinutes, SessionMax int64
}

var instance = registry.Scope{Kind: registry.ScopeInstance}

// LoadSigninSettings returns the effective values.
func LoadSigninSettings() SigninSettings {
	return SigninSettings{
		PasswordSignin:    registry.Bool(registry.KeyAuthPasswordSigninEnabled, instance),
		PasskeySignin:     registry.Bool(registry.KeyAuthPasskeySigninEnabled, instance),
		FederatedBlocked:  registry.Bool(registry.KeyAuthFederatedPasswordBlock, instance),
		TwofactorRequired: registry.String(registry.KeyAuthTwofactorRequired, instance),
		GraceHours:        registry.Int(registry.KeyAuthTwofactorGraceHours, instance),
		LockoutAttempts:   registry.Int(registry.KeyAuthLockoutAttempts, instance),
		LockoutMinutes:    registry.Int(registry.KeyAuthLockoutMinutes, instance),
		SessionMax:        registry.Int(registry.KeySessionMaxPerUser, instance),
	}
}

// SaveSigninSettings stores the changed values through F3 (site administrator, 422 rule texts, setting_set).
func SaveSigninSettings(ctx context.Context, doer *user_model.User, in SigninSettings) error {
	if doer == nil || !doer.IsAdmin {
		return util.ErrPermissionDenied
	}
	cur := LoadSigninSettings()
	values := map[string]any{}
	add := func(key string, changed bool, v any) {
		if changed {
			values[key] = v
		}
	}
	add(registry.KeyAuthPasswordSigninEnabled, in.PasswordSignin != cur.PasswordSignin, in.PasswordSignin)
	add(registry.KeyAuthPasskeySigninEnabled, in.PasskeySignin != cur.PasskeySignin, in.PasskeySignin)
	add(registry.KeyAuthFederatedPasswordBlock, in.FederatedBlocked != cur.FederatedBlocked, in.FederatedBlocked)
	add(registry.KeyAuthTwofactorRequired, in.TwofactorRequired != cur.TwofactorRequired, in.TwofactorRequired)
	add(registry.KeyAuthTwofactorGraceHours, in.GraceHours != cur.GraceHours, in.GraceHours)
	add(registry.KeyAuthLockoutAttempts, in.LockoutAttempts != cur.LockoutAttempts, in.LockoutAttempts)
	add(registry.KeyAuthLockoutMinutes, in.LockoutMinutes != cur.LockoutMinutes, in.LockoutMinutes)
	add(registry.KeySessionMaxPerUser, in.SessionMax != cur.SessionMax, in.SessionMax)
	return slithub_setting.SetManyAs(ctx, doer, slithub_setting.ScopeInstance(), values, nil) // X4-17
}

// RestorePasswordSigninByName is RestorePasswordSignin with the user named name as actor (the shell command, A-47).
func RestorePasswordSigninByName(ctx context.Context, name string) error {
	u, err := user_model.GetUserByName(ctx, name)
	if err != nil {
		return err
	}
	return RestorePasswordSignin(ctx, u)
}

// RestorePasswordSignin stores auth.password_signin_enabled = true with admin as actor (S4 D9); the running server
// reads it after a restart.
func RestorePasswordSignin(ctx context.Context, admin *user_model.User) error {
	_, err := slithub_setting.Set(ctx, admin, slithub_setting.ScopeInstance(), registry.KeyAuthPasswordSigninEnabled, true)
	return err
}
