// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-PLANS-06-005

import "time"

// SlithubRateLimit is the caller's usage of one rate-limit rule (S3, BR-PLANS-06-005)
type SlithubRateLimit struct {
	// rule name, e.g. "ratelimit.search"
	Name      string `json:"name"`
	Limit     int64  `json:"limit"`
	Remaining int64  `json:"remaining"`
	Used      int64  `json:"used"`
	// swagger:strfmt date-time
	Reset time.Time `json:"reset"`
	// fixed window length, or the token bucket's full-refill time
	WindowSeconds int64 `json:"window_seconds"`
}

// SlithubRateLimitStatus lists the caller's rate-limit usage (S3, BR-PLANS-06-005)
type SlithubRateLimitStatus struct {
	Resources []*SlithubRateLimit `json:"resources"`
}
