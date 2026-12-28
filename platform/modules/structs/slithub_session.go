// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-01-005

import "time"

// SlithubSession is one signed-in web session (BR-IAM-01-028)
type SlithubSession struct {
	ID        int64  `json:"id"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	// swagger:strfmt date-time
	CreatedAt time.Time `json:"created_at"`
	// swagger:strfmt date-time
	LastSeenAt time.Time `json:"last_seen_at"`
	Remembered bool      `json:"remembered"`
	// Current is false for token callers
	Current bool `json:"current"`
	// Passkey is true when the session was opened with a passkey sign-in
	Passkey bool `json:"passkey"`
}
