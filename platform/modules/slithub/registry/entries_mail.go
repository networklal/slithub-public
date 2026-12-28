// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Mail entries (contract S51 section 3), kept out of the hot entries.go.
const KeyMailInboundRequireTLS = "mail.inbound_require_tls"

func init() {
	register(&Entry{
		Key: KeyMailInboundRequireTLS, Kind: KindSwitch, Type: TypeBool,
		Description: "Refuse mail commands on the inbound SMTP listener until the client has negotiated STARTTLS (BR-ADMIN-08-020).",
		Default:     func() any { return true }, Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	})
}
