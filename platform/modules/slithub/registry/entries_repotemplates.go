// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeyReposBuiltinTemplates switches the built-in templates of new repositories (BR-REPO-01-009 Rule 5).
const KeyReposBuiltinTemplates = "repos.builtin_templates"

func init() {
	register(&Entry{
		Key: KeyReposBuiltinTemplates, Kind: KindValue, Type: TypeBool,
		Description: "Whether new repositories may use the built-in .gitignore, licence and label templates; an organisation or group owner may enforce the value for subgroups (BR-REPO-01-009).",
		Default:     func() any { return true },
		Scopes:      []ScopeKind{ScopeInstance, ScopeOrg}, Lockable: true, OwnerLockable: true,
	})
}
