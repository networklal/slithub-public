// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-06-027

import "time"

// SlithubCredential is one credential of the administrator inventory (BR-IAM-06-027).
// swagger:model
type SlithubCredential struct {
	// access_token, ssh_key, deploy_key, gpg_key or oauth2_application
	Type    string `json:"type"`
	ID      int64  `json:"id"`
	OwnerID int64  `json:"owner_id"`
	// user name; owner/repo for a deploy key; instance for an instance application
	Owner       string `json:"owner"`
	Name        string `json:"name"`
	Scopes      string `json:"scopes"`
	Fingerprint string `json:"fingerprint"`
	ClientID    string `json:"client_id"`
	// swagger:strfmt date-time
	CreatedAt time.Time `json:"created_at"`
	// swagger:strfmt date-time
	LastUsedAt *time.Time `json:"last_used_at"`
	// swagger:strfmt date-time
	ExpiresAt *time.Time `json:"expires_at"`
	// swagger:strfmt date-time
	RevokedAt *time.Time `json:"revoked_at"`
}

// SlithubCredentialCounts is the exact number of credentials per type (BR-IAM-06-027).
// swagger:model
type SlithubCredentialCounts struct {
	AccessToken       int64 `json:"access_token"`
	SSHKey            int64 `json:"ssh_key"`
	DeployKey         int64 `json:"deploy_key"`
	GPGKey            int64 `json:"gpg_key"`
	OAuth2Application int64 `json:"oauth2_application"`
}

// SlithubCredentialBulkDeleteOption selects the tokens and SSH keys of a bulk deletion (BR-IAM-06-030).
// swagger:model
type SlithubCredentialBulkDeleteOption struct {
	// user name; required unless all_users is set
	Owner string `json:"owner"`
	// access_token and/or ssh_key; empty means both
	Types []string `json:"types"`
	// every user; cannot be combined with owner
	AllUsers bool `json:"all_users"`
}

// SlithubCredentialType is one entry of the credential type catalogue (BR-IAM-05-001).
// swagger:model
type SlithubCredentialType struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// fixed prefix without its trailing "_"; empty for a signed or not issued type
	Prefix string `json:"prefix"`
	Owner  string `json:"owner"`
	// api, git_https, git_ssh, registries, runner_protocol, oauth_token_endpoint
	Uses   []string `json:"uses"`
	Expiry string   `json:"expiry"`
	// opaque, jwt or signed; empty for a type that is not issued
	Format string `json:"format"`
	Issued bool   `json:"issued"`
}
