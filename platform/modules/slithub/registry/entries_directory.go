// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Directory and provider entries (contract S17 section 3, contract S35 section 3), kept out of the hot entries.go.
const (
	KeyAuthExternalSigninEnabled = "auth.external_signin_enabled"
	KeyLDAPTimeoutSeconds        = "ldap.timeout_seconds"
	KeyLDAPNestedGroupDepth      = "ldap.nested_group_depth"
)

func directoryLimit(key, unit, desc string, def, minV, maxV int64) *Entry {
	e := identityLimit(key, unit, desc, def, minV, maxV)
	e.AdminOnly = true
	return e
}

func init() {
	register(&Entry{
		Key: KeyAuthExternalSigninEnabled, Kind: KindSwitch, Type: TypeBool,
		Description: "Allow sign-in through external sources (LDAP, SMTP, PAM, OAuth2, SSPI); off overrides every per-source sign-in switch, sync and import keep running (BR-IAM-02-033).",
		Default:     func() any { return true },
		Scopes:      []ScopeKind{ScopeInstance},
		AdminOnly:   true,
	},
		directoryLimit(KeyLDAPTimeoutSeconds, "seconds", "Dial and request timeout of an LDAP source whose own timeout is 0, per host of its host list (BR-IAM-02-005).", 10, 1, 300),
		directoryLimit(KeyLDAPNestedGroupDepth, "levels", "Levels of nested LDAP groups walked when a source accepts members of nested groups (BR-IAM-02-008).", 5, 1, 20),
	)
}
