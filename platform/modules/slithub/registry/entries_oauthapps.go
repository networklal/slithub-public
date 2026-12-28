// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// OAuth application restriction entries (contract S42 section 3), kept out of the hot entries.go.
const (
	KeyOAuthAppsRestricted  = "oauth_apps.restricted"
	KeyOAuthAppsAutoApprove = "oauth_apps.auto_approve"
)

func init() {
	register(&Entry{
		Key: KeyOAuthAppsRestricted, Kind: KindSwitch, Type: TypeBool,
		Description: "Refuses OAuth applications the organisation has not approved on its private data and writes; binds every subgroup (BR-IAM-05-015).",
		Default:     func() any { return false },
		Scopes:      []ScopeKind{ScopeOrg},
	}, &Entry{
		Key: KeyOAuthAppsAutoApprove, Kind: KindSwitch, Type: TypeBool,
		Description: "Approves an OAuth application approval request at once (BR-IAM-06-026 Rule 1).",
		Default:     func() any { return false },
		Scopes:      []ScopeKind{ScopeInstance}, AdminOnly: true,
	})
}
