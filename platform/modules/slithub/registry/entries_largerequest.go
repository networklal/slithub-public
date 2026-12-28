// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Rate limit of large files API requests (contract X18c D7, BR-REPO-02-052).
const (
	KeyRatelimitLargeRequestLimit  = "ratelimit.large_request_limit"
	KeyRatelimitLargeRequestWindow = "ratelimit.large_request_window"
	KeyRatelimitLargeRequestBytes  = "ratelimit.large_request_bytes"
)

func init() {
	register(window(KeyRatelimitLargeRequestLimit, KeyRatelimitLargeRequestWindow,
		"Files API and diffpatch requests over ratelimit.large_request_bytes per client (reference: requests over 20 MB are rate limited, BR-REPO-02-052)", 3, 30)...)
	register(&Entry{
		Key: KeyRatelimitLargeRequestBytes, Unit: "bytes", Kind: KindLimit, Type: TypeInt,
		Description: "Request body size above which a files API or diffpatch request counts toward ratelimit.large_request_limit; a request of unknown length counts.",
		Default:     func() any { return int64(20000000) },
		Min:         1, Max: 300000000,
		Scopes: []ScopeKind{ScopeInstance},
	})
}
