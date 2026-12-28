// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Rate limiter entries of contract X5 section 3, kept out of the hot entries.go.
const KeyRatelimitIPv6PrefixLength = "ratelimit.ipv6_prefix_length"

func init() {
	register(
		&Entry{
			Key: KeyRatelimitIPv6PrefixLength, Unit: "bits", Kind: KindLimit, Type: TypeInt,
			Description: "IPv6 clients are limited per prefix of this length; IPv4 clients per address.",
			Default:     func() any { return int64(64) }, Min: 32, Max: 128,
			Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
		},
	)
}
