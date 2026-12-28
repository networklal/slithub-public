// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ADMIN-07-001

import "time"

// SlithubAlert is one firing of an observability alert rule (contract C5 4.5, NFR-026)
type SlithubAlert struct {
	ID         int64      `json:"id"`
	Rule       string     `json:"rule"`
	State      string     `json:"state"`
	Value      int64      `json:"value"`
	Threshold  int64      `json:"threshold"`
	FiredAt    time.Time  `json:"fired_at"`
	LastSeenAt time.Time  `json:"last_seen_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
}
