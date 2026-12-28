// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Token policy and restriction entries (contract S26 section 3), kept out of the hot entries.go.
const (
	KeyTokenAuthDisabled           = "token.auth_disabled"
	KeyTokenPolicyPersonal         = "token_policy.personal"
	KeyTokenPolicyFineGrained      = "token_policy.fine_grained"
	KeyTokenPolicyProject          = "token_policy.project"
	KeyTokenPolicyGroup            = "token_policy.group"
	KeyTokenPolicyServiceAccount   = "token_policy.service_account"
	KeyTokenPolicyManagedUsers     = "token_policy.managed_users"
	KeyTokenRestrictionRepos       = "token.restriction_repos"
	KeyResourceTokenDefaultDays    = "resource_token.default_days"
	TokenPolicyLowerDecides        = "lower_decides"
	TokenPolicyBlocked             = "blocked"
	TokenPolicyAllowed             = "allowed"
	tokenRestrictionReposMax       = 1000
	resourceTokenDefaultDaysMax    = 366
	tokenRestrictionReposDefault   = 100
	resourceTokenDefaultDaysPreset = 30
)

// TokenPolicyKeys are the per-type policy entries, in display order.
var TokenPolicyKeys = []string{KeyTokenPolicyPersonal, KeyTokenPolicyFineGrained, KeyTokenPolicyProject, KeyTokenPolicyGroup, KeyTokenPolicyServiceAccount}

func init() {
	register(&Entry{
		Key: KeyTokenAuthDisabled, Kind: KindSwitch, Type: TypeBool,
		Description: "Disables authentication with every access token type (BR-IAM-05-008 Rule 4).",
		Default:     func() any { return false },
		Scopes:      []ScopeKind{ScopeInstance}, AdminOnly: true,
	}, &Entry{
		Key: KeyTokenPolicyManagedUsers, Kind: KindSwitch, Type: TypeBool,
		Description: "Disables the access tokens of the users this level manages; no cascade (BR-IAM-05-008).",
		Default:     func() any { return false },
		Scopes:      []ScopeKind{ScopeInstance, ScopeOrg},
	}, &Entry{
		Key: KeyTokenRestrictionRepos, Unit: "repositories", Kind: KindLimit, Type: TypeInt,
		Description: "Repositories listed in and allowed for one token restriction (BR-IAM-05-003).",
		Default:     func() any { return int64(tokenRestrictionReposDefault) }, Min: 1, Max: tokenRestrictionReposMax,
		Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	}, &Entry{
		Key: KeyResourceTokenDefaultDays, Unit: "days", Kind: KindLimit, Type: TypeInt,
		Description: "Prefilled expiry of project and group tokens (BR-IAM-05-013, BR-IAM-05-003 Rule 1).",
		Default:     func() any { return int64(resourceTokenDefaultDaysPreset) }, Min: 1, Max: resourceTokenDefaultDaysMax,
		Scopes: []ScopeKind{ScopeInstance, ScopeOrg},
	})
	for _, key := range TokenPolicyKeys {
		register(&Entry{
			Key: key, Kind: KindValue, Type: TypeString,
			Description: "Access policy of one token type: lower_decides, blocked or allowed; the first level that decides wins (BR-IAM-05-008).",
			Default:     func() any { return TokenPolicyLowerDecides },
			Enum:        []string{TokenPolicyLowerDecides, TokenPolicyBlocked, TokenPolicyAllowed},
			Scopes:      []ScopeKind{ScopeInstance, ScopeOrg},
		})
	}
}
