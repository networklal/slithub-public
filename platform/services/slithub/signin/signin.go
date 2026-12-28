// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package signin holds the sign-in switches, the federated-identity check, the account lockout, the web session
// registry and generated passwords (contract S4 D1 to D5, D8). services/auth imports it, so it imports neither
// services/auth nor services/slithub/setting.
package signin

import (
	"context"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"
)

var instance = registry.Scope{Kind: registry.ScopeInstance}

var timeNow = time.Now

// ErrFederatedPassword refuses a password of a user with a federated identity (D4).
var ErrFederatedPassword = util.NewInvalidArgumentErrorf("password sign-in is refused for accounts with a federated identity: rule auth.federated_password_blocked")

// PasswordFormEnabled reports whether the web offers password sign-in (D2).
func PasswordFormEnabled() bool {
	return registry.Bool(registry.KeyAuthPasswordSigninEnabled, instance)
}

// PasskeyEnabled reports whether the web offers passkey sign-in (D2).
func PasskeyEnabled() bool {
	return registry.Bool(registry.KeyAuthPasskeySigninEnabled, instance)
}

// FederatedBlocked reports whether u has a federated identity and the switch refuses its password (D4).
func FederatedBlocked(ctx context.Context, u *user_model.User) bool {
	if u == nil || !registry.Bool(registry.KeyAuthFederatedPasswordBlock, instance) {
		return false
	}
	if u.LoginType == auth.OAuth2 {
		return true
	}
	has, err := db.GetEngine(ctx).Where("user_id = ?", u.ID).Exist(new(user_model.ExternalLoginUser))
	if err != nil {
		log.Error("slithub federated check of %d: %v", u.ID, err)
		return true
	}
	return has
}

// GeneratedPassword is the random password of an account created through an external provider (D8); it is
// never shown, logged or mailed.
func GeneratedPassword() string {
	return util.CryptoRandomString(registry.Int(registry.KeyAuthGeneratedPasswordLength, instance))
}
