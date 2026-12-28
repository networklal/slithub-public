// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package auth holds recent re-authentication and the administrator two-factor guard (foundation F6,
// BR-IAM-01-010, NFR-015).
package auth

import (
	"context"
	"sync"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	slithub_scim_model "gitea.dev/models/slithub/scim"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/audit"
	auth_service "gitea.dev/services/auth"
)

// adminRequireTwoFactor reads [security] SLITHUB_ADMIN_REQUIRE_TWO_FACTOR once (F6 D6, D7).
var adminRequireTwoFactor = sync.OnceValue(func() bool {
	return setting.CfgProvider.Section("security").Key("SLITHUB_ADMIN_REQUIRE_TWO_FACTOR").MustBool(true)
})

// AdminRequireTwoFactorForTest is only for tests of other packages (A-56).
var AdminRequireTwoFactorForTest = &adminRequireTwoFactor

// IsRecent reports whether the session holds a proof younger than auth.reauth_window_minutes (D1, D2).
func IsRecent(sess session.Store, now time.Time) bool {
	at, ok := sess.Get(session.KeySlithubReauthUnix).(int64)
	if !ok {
		return false
	}
	window := registry.Int(registry.KeyAuthReauthWindowMinutes, registry.Scope{Kind: registry.ScopeInstance})
	return now.Unix()-at <= window*int64(time.Minute/time.Second)
}

// Touch records now as the time of the latest proof or sensitive action (D1, D2).
func Touch(sess session.Store, now time.Time) error {
	return sess.Set(session.KeySlithubReauthUnix, now.Unix())
}

// HasTOTP reports whether the doer has an authenticator app enrolled.
func HasTOTP(ctx context.Context, doer *user_model.User) (bool, error) {
	return auth_model.HasTwoFactorByUID(ctx, doer.ID)
}

// Confirm checks the doer's password or, failing that, an authenticator code (4.1). A wrong proof is false with a
// nil error; a wrong code is recorded as a failed two-factor authentication (D11).
func Confirm(ctx context.Context, doer *user_model.User, password, passcode string) (bool, error) {
	if password != "" {
		// shortcut: any sign-in error (wrong password, unknown, prohibited) counts as a wrong proof
		if u, _, err := auth_service.UserSignIn(ctx, doer.Name, password); err == nil && u.ID == doer.ID {
			return true, nil
		}
	}
	if passcode == "" {
		return false, nil
	}
	twofa, err := auth_model.GetTwoFactorByUID(ctx, doer.ID)
	if auth_model.IsErrTwoFactorNotEnrolled(err) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	ok, err := twofa.ValidateAndConsumeTOTP(ctx, passcode)
	if err != nil {
		return false, err
	}
	if !ok {
		audit.RecordAs(ctx, doer, audit_model.UserAuthenticationFailTwoFactor, doer)
	}
	return ok, nil
}

// AdminNeedsTwoFactor reports whether the doer is a site administrator without TOTP or WebAuthn while the switch is
// on (D6).
func AdminNeedsTwoFactor(ctx context.Context, doer *user_model.User) (bool, error) {
	if doer == nil || !doer.IsAdmin || !adminRequireTwoFactor() {
		return false, nil
	}
	has, err := auth_model.HasTwoFactorOrWebAuthn(ctx, doer.ID)
	return !has, err
}

// MayCreateAccounts reports whether this request carries the rights that creating an account asks for (BR-IAM-02-001,
// BR-IAM-06-001): the effective doer is a site administrator, with the second factor when required, and a token request
// holds write:admin. A failed check is false.
func MayCreateAccounts(ctx context.Context, doer *user_model.User) bool {
	if doer == nil || !doer.IsAdmin {
		return false
	}
	needs, err := AdminNeedsTwoFactor(ctx, doer)
	if err != nil {
		log.Error("slithub MayCreateAccounts: %v", err)
		return false
	}
	if needs {
		return false
	}
	value, isToken := middleware.GetContextData(ctx)["ApiTokenScope"]
	if !isToken {
		return true
	}
	scope, ok := value.(auth_model.AccessTokenScope)
	if !ok {
		return false
	}
	has, err := scope.HasScope(auth_model.AccessTokenScopeWriteAdmin)
	if err != nil {
		log.Error("slithub MayCreateAccounts: %v", err)
		return false
	}
	return has
}

// SCIMTokenRequest reports whether the request is the SCIM token Bot using exactly the token of the SCIM token row
// (X11-24, D-83): only then is the second factor waived, and only under /api/v1/scim/v2.
func SCIMTokenRequest(ctx context.Context, doer *user_model.User, tokenID int64) (bool, error) {
	if doer == nil || !doer.IsTypeBot() || tokenID <= 0 {
		return false, nil
	}
	row, err := slithub_scim_model.TokenRow(ctx)
	if err != nil || row == nil {
		return false, err
	}
	return row.LocalID == doer.ID && row.TokenID == tokenID, nil
}

// IsSCIMBot reports whether doer is the SCIM token account Bot (X11-24, D-83: refused Sudo).
func IsSCIMBot(ctx context.Context, doer *user_model.User) bool {
	return doer != nil && doer.IsTypeBot() && slithub_scim_model.IsTokenAccount(ctx, doer.ID)
}
