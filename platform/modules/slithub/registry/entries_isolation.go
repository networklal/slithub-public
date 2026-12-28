// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeySecuritySubdomainIsolation is the switch of the content host (contract S50 section 3), kept out of the hot
// entries.go.
const KeySecuritySubdomainIsolation = "security.subdomain_isolation"

func init() {
	register(&Entry{
		Key: KeySecuritySubdomainIsolation, Kind: KindSwitch, Type: TypeBool, AdminOnly: true,
		Description: "Serve raw files, rendered files and attachments from the content host SLITHUB_CONTENT_HOST, and package and container registries from registry.<DOMAIN>; the save needs a wildcard certificate (BR-ADMIN-08-011).",
		Default:     func() any { return false }, Scopes: []ScopeKind{ScopeInstance},
	})
}
