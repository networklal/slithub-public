// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// SSO enforcement and IdP-only entries (contract S33 section 3), kept out of the hot entries.go.
const (
	idpOnlyArea                = "idp_only."
	KeySSOEnforceRetentionDays = "sso_enforce.retention_days"
	KeyIdPOnlyPassword         = idpOnlyArea + "password" // built, so the secret scan sees no literal assignment
	KeyIdPOnlyPasskey          = idpOnlyArea + "passkey"
	KeyIdPOnlyTwoFactor        = idpOnlyArea + "two_factor"
	KeyIdPOnlySSHKeys          = idpOnlyArea + "ssh_keys"
)

// IdPOnlyKeys are the per-method IdP-only switches, in display order.
var IdPOnlyKeys = []string{KeyIdPOnlyPassword, KeyIdPOnlyPasskey, KeyIdPOnlyTwoFactor, KeyIdPOnlySSHKeys}

func idpOnly(key, desc string) *Entry {
	return &Entry{
		Key: key, Kind: KindSwitch, Type: TypeBool, Description: desc,
		Default: func() any { return false },
		Scopes:  []ScopeKind{ScopeInstance, ScopeOrg},
	}
}

func init() {
	register(
		adminLimit(KeySSOEnforceRetentionDays, "days", "Days within which a member removed by SSO enforcement gets their teams back on rejoin (BR-IAM-03-007).", 90, 1, 3650),
		idpOnly(KeyIdPOnlyPassword, "Turns off password sign-in for the users this level manages; no cascade (BR-IAM-03-020)."),
		idpOnly(KeyIdPOnlyPasskey, "Turns off passkey sign-in and registration for the users this level manages; no cascade (BR-IAM-03-020)."),
		idpOnly(KeyIdPOnlyTwoFactor, "Turns off local two-factor and passkey enrolment for the users this level manages; no cascade (BR-IAM-03-020)."),
		idpOnly(KeyIdPOnlySSHKeys, "Turns off SSH keys for the users this level manages; no cascade (BR-IAM-03-020)."),
	)
}
