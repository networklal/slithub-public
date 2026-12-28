// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// SAML source keys (contract S19 section 3).
const (
	KeySAMLRequestTTL = "saml.request_ttl"
	KeySAMLSPCertDays = "saml.sp_cert_days"

	KeySAMLBlockAdminSync = "saml.block_admin_sync"
)

func init() {
	register(
		adminLimit(KeySAMLRequestTTL, "seconds", "Lifetime of a pending SAML authentication request.", 300, 60, 3600),
		adminLimit(KeySAMLSPCertDays, "days", "Validity of a generated SAML service provider certificate.", 3650, 30, 7300),
		&Entry{
			Key: KeySAMLBlockAdminSync, Kind: KindSwitch, Type: TypeBool,
			Description: "On: a SAML assertion never grants or removes site administrator rights. Off: an instance-level SAML source sets them, for the accounts it manages, from the administrator attribute (BR-IAM-03-001 Rule 6).",
			Default:     func() any { return true },
			Scopes:      []ScopeKind{ScopeInstance}, AdminOnly: true,
		},
	)
}
