// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Identity, session and credential entries (contract S1 section 3), kept out of the hot entries.go (S1 D2).
const (
	KeySignupUserCap               = "signup.user_cap"
	KeySessionRememberMeEnabled    = "session.remember_me_enabled"
	KeySessionGitTwofactorRequired = "session.git_twofactor_required"
	KeySessionGitTwofactorMinutes  = "session.git_twofactor_minutes"
	KeyTokenExpiryRequired         = "token.expiry_required"
	KeyTokenMaxLifetimeDays        = "token.max_lifetime_days"
	KeyTokenRevokeGraceHours       = "token.revoke_grace_hours"
	KeyTokenBotInactiveDays        = "token.bot_inactive_days"
	KeySSHKeyExpiryRequired        = "ssh.key_expiry_required"
	KeySSHKeyMaxLifetimeDays       = "ssh.key_max_lifetime_days"
)

func identityLimit(key, unit, desc string, def, minV, maxV int64) *Entry {
	return &Entry{
		Key: key, Unit: unit, Kind: KindLimit, Type: TypeInt, Description: desc,
		Default: func() any { return def }, Min: minV, Max: maxV, Scopes: []ScopeKind{ScopeInstance},
	}
}

func identitySwitch(key, desc string, def bool) *Entry {
	return &Entry{
		Key: key, Kind: KindSwitch, Type: TypeBool, Description: desc,
		Default: func() any { return def }, Scopes: []ScopeKind{ScopeInstance},
	}
}

func init() {
	register(
		identityLimit(KeySignupUserCap, "accounts", "Active accounts above which a self-service sign-up waits for approval; 0 means no cap (BR-ADMIN-01-012).", 0, 0, 1000000),
		identitySwitch(KeySessionRememberMeEnabled, "Offer remember-me at sign-in (BR-ADMIN-01-020).", true),
		identitySwitch(KeySessionGitTwofactorRequired, "Require a two-factor Git session for Git over SSH from users with TOTP (BR-ADMIN-01-020).", false),
		identityLimit(KeySessionGitTwofactorMinutes, "minutes", "Length of the Git session after two-factor verification (BR-ADMIN-01-020).", 15, 1, 10080),
		identitySwitch(KeyTokenExpiryRequired, "New access tokens need an expiry date (BR-ADMIN-01-021 Rule 1, A-56 default on).", true),
		identityLimit(KeyTokenMaxLifetimeDays, "days", "Maximum access token lifetime; 0 means no cap (BR-ADMIN-01-021).", 365, 0, 365),
		identityLimit(KeyTokenRevokeGraceHours, "hours", "Hours a token may stay past the lifetime before the cleanup task revokes it (BR-ADMIN-01-021).", 3, 0, 168),
		identityLimit(KeyTokenBotInactiveDays, "days", "Days after which unused bot tokens and then the bots are removed; 0 keeps them (BR-ADMIN-01-021).", 30, 0, 3650),
		identitySwitch(KeySSHKeyExpiryRequired, "New SSH keys need an expiry date (BR-ADMIN-01-023).", true),
		identityLimit(KeySSHKeyMaxLifetimeDays, "days", "Maximum SSH key lifetime; 0 means no cap (BR-ADMIN-01-023).", 365, 0, 365),
	)
}
