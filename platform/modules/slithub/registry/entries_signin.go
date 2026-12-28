// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import "gitea.dev/modules/setting"

// Sign-in, lockout, two-factor and session entries (contract S4 section 3), kept out of the hot entries.go (S1 D2).
const (
	KeyAuthPasswordSigninEnabled   = "auth.password_signin_enabled"
	KeyAuthPasskeySigninEnabled    = "auth.passkey_signin_enabled"
	KeyAuthFederatedPasswordBlock  = "auth.federated_password_blocked"
	KeyAuthTwofactorRequired       = "auth.twofactor_required"
	KeyAuthTwofactorGraceHours     = "auth.twofactor_grace_hours"
	KeyAuthLockoutAttempts         = "auth.lockout_attempts"
	KeyAuthLockoutMinutes          = "auth.lockout_minutes"
	KeyAuthGeneratedPasswordLength = "auth.generated_password_length"
	KeySessionMaxPerUser           = "session.max_per_user"
	KeySessionActivitySeconds      = "session.activity_seconds"
	KeyAuthOrgTwofactorRequired    = "auth.org_twofactor_required"
	KeyAuthOrgTwofactorSecureOnly  = "auth.org_twofactor_secure_only"
	KeyAuthRecoveryAttemptsPerHour = "auth.recovery_attempts_per_hour"
	KeyAuthRecoveryCodeCount       = "auth.recovery_code_count"
	KeyAuthRecoveryCodeLength      = "auth.recovery_code_length"

	TwofactorOff    = "off"
	TwofactorAll    = "all"
	TwofactorAdmins = "admins"
)

func init() {
	register(
		&Entry{
			Key: KeyAuthPasswordSigninEnabled, Kind: KindSwitch, Type: TypeBool,
			Description: "Offer password sign-in on the web (BR-IAM-01-005 #1; restore with gitea admin auth restore-signin, #2).",
			Default:     func() any { return setting.Service.EnablePasswordSignInForm },
			IniKey:      "[service] ENABLE_PASSWORD_SIGNIN_FORM",
			Scopes:      []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyAuthPasskeySigninEnabled, Kind: KindSwitch, Type: TypeBool,
			Description: "Offer passkey sign-in on the web (BR-IAM-01-005 #1; BRD reference: on).",
			Default:     func() any { return setting.Service.EnablePasskeyAuth },
			IniKey:      "[service] ENABLE_PASSKEY_AUTHENTICATION",
			Scopes:      []ScopeKind{ScopeInstance},
		},
		identitySwitch(KeyAuthFederatedPasswordBlock, "Refuse passwords and passkeys of users with a federated identity (BR-IAM-01-005 #3, A-37 default on).", true),
		&Entry{
			Key: KeyAuthTwofactorRequired, Kind: KindValue, Type: TypeString,
			Description: "Who must use two-factor authentication: off, all or admins (BR-IAM-01-024 #1, #2).",
			Default: func() any {
				if setting.TwoFactorAuthEnforced {
					return TwofactorAll
				}
				return TwofactorOff
			},
			IniKey: "[security] TWO_FACTOR_AUTH",
			Enum:   []string{TwofactorOff, TwofactorAll, TwofactorAdmins},
			Scopes: []ScopeKind{ScopeInstance},
		},
		identityLimit(KeyAuthTwofactorGraceHours, "hours", "Hours after a user's first check before the two-factor requirement is enforced; 0 enforces at once (BR-IAM-01-024 #1, A-40).", 0, 0, 8760),
		identityLimit(KeyAuthLockoutAttempts, "attempts", "Consecutive failed passwords that lock an account; 0 turns lockout off (BR-IAM-01-033 #1, #4; BRD reference 10, A-38).", 10, 0, 1000),
		identityLimit(KeyAuthLockoutMinutes, "minutes", "Minutes an account stays locked after too many failed passwords (BR-IAM-01-033 #3; BRD reference 10, A-38).", 10, 1, 1440),
		identityLimit(KeyAuthGeneratedPasswordLength, "characters", "Length of the random password of accounts created through an external provider (BR-IAM-01-032 #3; BRD reference 128, A-40).", 128, 32, 512),
		identityLimit(KeySessionMaxPerUser, "sessions", "Active web sessions per user; a new one deletes the oldest (BR-IAM-01-028; BRD reference 100, A-39).", 100, 1, 10000),
		identityLimit(KeySessionActivitySeconds, "seconds", "Interval at which a session's last activity time is written (BR-IAM-01-028, A-39).", 60, 1, 86400),
		&Entry{
			Key: KeyAuthOrgTwofactorRequired, Kind: KindSwitch, Type: TypeBool,
			Description: "Members and outside collaborators of this organization and its subgroups need a second factor to use its repositories; owners are exempt (BR-IAM-01-025).",
			Default:     func() any { return false },
			Scopes:      []ScopeKind{ScopeOrg},
		},
		&Entry{
			Key: KeyAuthOrgTwofactorSecureOnly, Kind: KindSwitch, Type: TypeBool,
			Description: "Only passkeys, security keys and authenticator apps count as a second factor; turning it on also requires two-factor (BR-IAM-01-025 #4).",
			Default:     func() any { return false },
			Scopes:      []ScopeKind{ScopeOrg},
		},
		recoveryLimit(KeyAuthRecoveryAttemptsPerHour, "attempts", "Refused recovery codes per client address per hour before further attempts for the setup account answer 429; 0 turns the limit off (BR-IAM-03-023).", 10, 0, 1000),
		recoveryLimit(KeyAuthRecoveryCodeCount, "codes", "Recovery codes made by one Generate or Download of the setup account (BR-IAM-03-023 Rule 3).", 10, 1, 50),
		recoveryLimit(KeyAuthRecoveryCodeLength, "characters", "Characters of one recovery code (BR-IAM-03-023 Rule 3).", 16, 16, 64),
	)
}

// recoveryLimit is an instance limit only a site administrator sets (contract S46 3.2).
func recoveryLimit(key, unit, desc string, def, minV, maxV int64) *Entry {
	e := identityLimit(key, unit, desc, def, minV, maxV)
	e.AdminOnly = true
	return e
}
