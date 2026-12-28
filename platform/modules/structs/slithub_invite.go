// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ORG-02-005

import "time"

// SlithubCreateInvitationOption invites a user name or an e-mail address (exactly one of the two)
type SlithubCreateInvitationOption struct {
	// team name (organisation and group invitations)
	Team string `json:"team"`
	// user name of an existing account, added at once
	Username string `json:"username"`
	// e-mail address, invited by mail
	Email string `json:"email"`
	// project invitations: a predefined role key or the decimal ID of a custom role
	Role string `json:"role"`
	// access expiry date (YYYY-MM-DD or RFC 3339; only the UTC date is kept)
	ExpiresAt string `json:"expires_at"`
}

// SlithubInvitation is an invitation, or the result of an invitation by user name
type SlithubInvitation struct {
	ID            int64      `json:"id"`
	Kind          string     `json:"kind"`
	Team          string     `json:"team,omitempty"`
	Repository    string     `json:"repository,omitempty"`
	Email         string     `json:"email,omitempty"`
	Username      string     `json:"username,omitempty"`
	Role          string     `json:"role"`
	RoleID        int64      `json:"role_id"`
	ExpiresAt     *time.Time `json:"expires_at"`
	CreatedAt     time.Time  `json:"created_at"`
	RemindersSent int        `json:"reminders_sent"`
}

// SlithubCreateShareOption shares a project or group with a group
type SlithubCreateShareOption struct {
	// receiving group (organisation name or subgroup path)
	Group string `json:"group" binding:"Required"`
	// maximum role: a predefined role key
	MaxRole string `json:"max_role" binding:"Required"`
	// access expiry date (YYYY-MM-DD or RFC 3339)
	ExpiresAt string `json:"expires_at"`
}

// SlithubShare is a share of a project or group with a group
type SlithubShare struct {
	ID        int64      `json:"id"`
	Kind      string     `json:"kind"`
	Target    string     `json:"target"`
	Group     string     `json:"group"`
	GroupID   int64      `json:"group_id"`
	MaxRole   string     `json:"max_role"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
}

// SlithubSharePolicy is the sharing policy of an organisation
type SlithubSharePolicy struct {
	PreventSharing bool    `json:"prevent_sharing"`
	RemovedShares  []int64 `json:"removed_shares,omitempty"`
}
