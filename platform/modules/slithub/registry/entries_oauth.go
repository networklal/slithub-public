// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// OAuth provider entries (contract S20 section 3), kept out of the hot entries.go.
const KeyOAuthTokensPerScope = "oauth.tokens_per_scope"

func init() {
	register(&Entry{
		Key: KeyOAuthTokensPerScope, Unit: "tokens", Kind: KindLimit, Type: TypeInt,
		Description: "Active OAuth tokens per user, application and scope; a new one beyond it revokes the oldest unused (BR-API-04-009).",
		Default:     func() any { return int64(10) }, Min: 1, Max: 1000,
		Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	})
}
