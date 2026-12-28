// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Snippet settings (contract W18-COLLAB03b D10, BR-ADMIN-03-005, BR-COLLAB-03-021).
const (
	KeySnippetsDefaultVisibility = "snippets.default_visibility"
	KeySnippetsUnlistListed      = "snippets.unlist_listed"
	KeySnippetsMaxSizeMB         = "snippets.max_size_mb"
)

func init() {
	register(
		&Entry{
			Key: KeySnippetsDefaultVisibility, Kind: KindValue, Type: TypeString,
			Description: "Visibility preselected for a new snippet (BR-ADMIN-03-005).",
			Default:     func() any { return "private" },
			Enum:        []string{"private", "unlisted", "internal"},
			Scopes:      []ScopeKind{ScopeInstance},
			AdminOnly:   true,
		},
		switchEntry(KeySnippetsUnlistListed, "A snippet that has been internal (listed) may be made unlisted (BR-COLLAB-03-021 Rule 3).", []ScopeKind{ScopeInstance}, false, true),
		obsLimit(KeySnippetsMaxSizeMB, "MiB", "Size of a snippet with its history at which pushes and new snippets are refused; 0 means no limit (BR-COLLAB-03-023).", 50, 0, 102400),
	)
}
