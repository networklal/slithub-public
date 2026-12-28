// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Token record and service account entries (contract S15 section 3, defaults A-79), kept out of the hot entries.go.
const (
	KeyTokenSAMaxLifetimeDays          = "token.sa_max_lifetime_days"
	KeyTokenRecentIPCount              = "token.recent_ip_count"
	KeyTokenIPRefreshSeconds           = "token.ip_refresh_seconds"
	KeyServiceAccountOwnerCreate       = "service_account.owner_create"
	KeyServiceAccountTokenNoExpiry     = "service_account.token_no_expiry"
	serviceAccountTokenLifetimeMaxDays = 3650
)

func init() {
	register(&Entry{
		Key: KeyTokenSAMaxLifetimeDays, Unit: "days", Kind: KindLimit, Type: TypeInt,
		Description: "Maximum service account token lifetime; 0 means no cap; an organisation may only tighten it (BR-IAM-05-007).",
		Default:     func() any { return int64(0) }, Min: 0, Max: serviceAccountTokenLifetimeMaxDays,
		Scopes: []ScopeKind{ScopeInstance, ScopeOrg}, Lockable: true,
	}, &Entry{
		Key: KeyTokenRecentIPCount, Unit: "addresses", Kind: KindLimit, Type: TypeInt,
		Description: "Source addresses kept and shown per access token (BR-IAM-05-002).",
		Default:     func() any { return int64(5) }, Min: 1, Max: 20,
		Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	}, &Entry{
		Key: KeyTokenIPRefreshSeconds, Unit: "seconds", Kind: KindLimit, Type: TypeInt,
		Description: "Seconds before the use time of a known token source address is written again (BR-IAM-05-002).",
		Default:     func() any { return int64(60) }, Min: 1, Max: 3600,
		Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	}, &Entry{
		Key: KeyServiceAccountOwnerCreate, Kind: KindSwitch, Type: TypeBool,
		Description: "Owners of top-level organisations may create organisation service accounts (BR-IAM-05-029).",
		Default:     func() any { return false },
		Scopes:      []ScopeKind{ScopeInstance, ScopeOrg}, Lockable: true, AdminOnly: true,
	}, &Entry{
		Key: KeyServiceAccountTokenNoExpiry, Kind: KindSwitch, Type: TypeBool,
		Description: "Service account tokens may be created without an expiry date (BR-IAM-05-030).",
		Default:     func() any { return false },
		Scopes:      []ScopeKind{ScopeInstance, ScopeOrg}, Lockable: true, AdminOnly: true, // D-49: BR-IAM-05-007 Rule 4, lower levels may not loosen
	})
}
