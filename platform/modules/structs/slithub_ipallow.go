// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ORG-04-018

import "time"

// SlithubIPAllowEntry is one range of an IP allow list (BR-ORG-04-018).
// swagger:model
type SlithubIPAllowEntry struct {
	ID          int64  `json:"id"`
	CIDR        string `json:"cidr"`
	Description string `json:"description"`
	// swagger:strfmt date-time
	CreatedAt time.Time `json:"created_at"`
}

// SlithubIPAllowOption adds a range (a CIDR or a bare address) to an IP allow list.
// swagger:model
type SlithubIPAllowOption struct {
	// required: true
	CIDR        string `json:"cidr" binding:"Required"`
	Description string `json:"description"`
}

// SlithubIPAllowCheckOption is the address the check tool decides on.
// swagger:model
type SlithubIPAllowCheckOption struct {
	// required: true
	Address string `json:"address" binding:"Required"`
}

// SlithubIPAllowCheck is the answer of the check tool: whether the address would be allowed, whether a list is in
// force, and the address of the caller as the server sees it.
// swagger:model
type SlithubIPAllowCheck struct {
	Address     string `json:"address"`
	Allowed     bool   `json:"allowed"`
	InForce     bool   `json:"in_force"`
	YourAddress string `json:"your_address"`
}
