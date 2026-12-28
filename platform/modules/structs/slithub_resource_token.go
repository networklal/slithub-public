// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-05-013

import "time"

// SlithubTokenRestrictionOption limits an access token to one owner and optionally to repositories of it (BR-IAM-05-003).
// swagger:model
type SlithubTokenRestrictionOption struct {
	// the token owner or an organisation it belongs to
	// required: true
	Owner string `json:"owner" binding:"Required"`
	// repository names of that owner; empty means every repository of the owner
	Repositories []string `json:"repositories"`
}

// SlithubTokenRestriction is the restriction of an access token.
// swagger:model
type SlithubTokenRestriction struct {
	TokenID      int64    `json:"token_id"`
	Owner        string   `json:"owner"`
	Repositories []string `json:"repositories"`
}

// SlithubCreateResourceTokenOption creates a project or group access token (BR-IAM-05-013).
// swagger:model
type SlithubCreateResourceTokenOption struct {
	// MaxSize(20), A-50: keeps the bot login within the 40-character name width (routers/web/slithub/resource_token.go:134)

	// required: true
	Name string `json:"name" binding:"Required;AlphaDashDot;MaxSize(20)"`
	// reporter, developer or maintainer
	// required: true
	Role string `json:"role" binding:"Required;In(reporter,developer,maintainer)"`
	// swagger:strfmt date-time
	ExpiresAt *time.Time `json:"expires_at"`
}

// SlithubResourceToken is a project or group access token and its bot user.
// swagger:model
type SlithubResourceToken struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Bot        string `json:"bot"`
	Role       string `json:"role"`
	AccessMode string `json:"access_mode"`
	// the token value, only in the creation answer
	Token string `json:"sha1,omitempty"`
	// swagger:strfmt date-time
	ExpiresAt *time.Time `json:"expires_at"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
}
