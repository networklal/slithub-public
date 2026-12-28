// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// SCIM provisioning entries (contract S24 section 3), kept out of the hot entries.go.
const (
	KeySCIMVerifiedDomains    = "scim.verified_domains"
	KeySCIMUsernameMaxLength  = "scim.username_max_length"
	KeySCIMSuffixTries        = "scim.suffix_tries"
	KeySCIMTokenDays          = "scim.token_days"
	KeySCIMPageMax            = "scim.page_max"
	KeySCIMLinkAdminTeams     = "scim.link_admin_teams"
	KeyRatelimitSCIMAPILimit  = "ratelimit.scim_api_limit"
	KeyRatelimitSCIMAPIWindow = "ratelimit.scim_api_window"
)

func init() {
	register(
		&Entry{
			Key: KeySCIMVerifiedDomains, Unit: "domains", Kind: KindValue, Type: TypeString,
			Description: "Comma-separated verified e-mail domains; their users are managed and get the welcome mail (BR-IAM-03-019).",
			Default:     func() any { return "" },
			Scopes:      []ScopeKind{ScopeInstance}, AdminOnly: true,
			Check: checkDomains,
		},
		adminLimit(KeySCIMUsernameMaxLength, "characters", "Longest username SCIM derives from an IdP userName (BR-IAM-03-016).", 39, 1, 40),
		adminLimit(KeySCIMSuffixTries, "tries", "Numbered suffixes tried for a taken SCIM username before a random one (BR-IAM-03-016).", 4, 0, 20),
		adminLimit(KeySCIMTokenDays, "days", "Lifetime of a generated SCIM token (BR-IAM-03-018).", 365, 1, 3650),
		adminLimit(KeySCIMPageMax, "resources", "Most resources one SCIM list response returns (BR-IAM-03-018).", 100, 1, 1000),
		&Entry{
			Key: KeySCIMLinkAdminTeams, Kind: KindSwitch, Type: TypeBool,
			Description: "SCIM groups may link Owners teams and teams with administrator access (BR-IAM-03-018, D-81).",
			Default:     func() any { return false },
			Scopes:      []ScopeKind{ScopeInstance}, AdminOnly: true,
		},
	)
	register(window(KeyRatelimitSCIMAPILimit, KeyRatelimitSCIMAPIWindow, "SCIM API requests per client (no BRD reference, S24 D9 default 600 per 60 s)", 600, 60)...)
}
