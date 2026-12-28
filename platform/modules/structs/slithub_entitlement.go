// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-PLANS-01-001

// SlithubFeature is one entry of the entitlement catalog (BR-PLANS-01-001)
type SlithubFeature struct {
	// <area>.<name>, stable
	Key         string `json:"key"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// ga or preview
	Lifecycle string `json:"lifecycle"`
	// always enabled
	State string `json:"state"`
}
