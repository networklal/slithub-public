// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// User class entries (contract S27 section 3), kept out of the hot entries.go.
const KeyUserclassExternalSources = "userclass.external_sources"

func init() {
	register(&Entry{
		Key: KeyUserclassExternalSources, Unit: "source names", Kind: KindValue, Type: TypeString,
		Description: "Comma-separated sign-in source names whose users are external (BR-IAM-04-025).",
		Default:     func() any { return "" },
		Scopes:      []ScopeKind{ScopeInstance},
		AdminOnly:   true,
	})
}
