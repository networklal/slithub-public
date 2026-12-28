// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Installable app entries (contract S34 section 3), kept out of the hot entries.go.
const (
	KeyAppsMaxCallbackURLs = "apps.max_callback_urls"
	KeyAppsMaxPerOwner     = "apps.max_per_owner"
	KeyAppsTokenMinutes    = "apps.token_minutes"
	KeyAppsJWTMaxSeconds   = "apps.jwt_max_seconds"
	KeyAppsMaxKeys         = "apps.max_keys"
	KeyAppsInstallApproval = "apps.install_approval"
	KeyAppsWhoMayRequest   = "apps.who_may_request"
	AppsRequestMembers     = "members"
	AppsRequestRepoAdmins  = "repo_admins"
	AppsRequestNobody      = "nobody"

	// Mint rate limits (contract X13c 4.4, X13-29); window entries of the S3 form, 0 disables.
	KeyRatelimitAppMintLimit              = "ratelimit.app_mint_limit"
	KeyRatelimitAppMintWindow             = "ratelimit.app_mint_window"
	KeyRatelimitAppMintInstallationLimit  = "ratelimit.app_mint_installation_limit"
	KeyRatelimitAppMintInstallationWindow = "ratelimit.app_mint_installation_window"
)

func init() {
	limit := func(key, unit, desc string, def, lo, hi int64) *Entry {
		return &Entry{
			Key: key, Unit: unit, Kind: KindLimit, Type: TypeInt, Description: desc,
			Default: func() any { return def }, Min: lo, Max: hi,
			Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
		}
	}
	register(
		limit(KeyAppsMaxCallbackURLs, "URLs", "Callback URLs one installable app may register (BR-API-04-001 Rule 1).", 10, 1, 100),
		limit(KeyAppsMaxPerOwner, "apps", "Installable apps one user or organisation may own (BR-API-04-001 Rule 6, A-40).", 100, 1, 10000),
		limit(KeyAppsTokenMinutes, "minutes", "Lifetime of an app installation token (BR-API-04-007 Rule 1: at most 1 hour, X13-57).", 60, 1, 60),
		limit(KeyAppsJWTMaxSeconds, "seconds", "Longest lifetime (exp - iat) of an app JWT that mints installation tokens (BR-API-04-007).", 600, 60, 3600),
		limit(KeyAppsMaxKeys, "keys", "Private keys one installable app may hold (BR-API-04-007 Rule 2).", 25, 1, 100),
		&Entry{
			Key: KeyAppsInstallApproval, Kind: KindSwitch, Type: TypeBool,
			Description: "Repository administrators' app installations need owner approval (BR-API-04-005 Rule 1).",
			Default:     func() any { return false },
			Scopes:      []ScopeKind{ScopeInstance, ScopeOrg}, Lockable: true,
		},
		&Entry{
			Key: KeyAppsWhoMayRequest, Kind: KindValue, Type: TypeString,
			Description: "Who may request an app installation: members, repo_admins or nobody (BR-API-04-005 Rule 1).",
			Default:     func() any { return AppsRequestMembers },
			Enum:        []string{AppsRequestMembers, AppsRequestRepoAdmins, AppsRequestNobody},
			Scopes:      []ScopeKind{ScopeInstance, ScopeOrg}, Lockable: true,
		},
	)
	register(window(KeyRatelimitAppMintLimit, KeyRatelimitAppMintWindow, "Installation-token mints per client address (X13-29, no BRD reference; default 120 per 60 s)", 120, 60)...)
	register(window(KeyRatelimitAppMintInstallationLimit, KeyRatelimitAppMintInstallationWindow, "Installation-token mints per installation (X13-29, no BRD reference; default 120 per 3600 s)", 120, 3600)...)
}
