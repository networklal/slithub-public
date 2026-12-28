// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-API-04-001

import "time"

// SlithubAppUser names an account of an installable app (contract S34 section 5)
type SlithubAppUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// CreateSlithubAppOption registers an installable app (BR-API-04-001)
type CreateSlithubAppOption struct {
	// required: true
	Name               string            `json:"name" binding:"Required;MaxSize(100)"`
	Description        string            `json:"description"`
	RedirectURIs       []string          `json:"redirect_uris"`
	SetupURL           string            `json:"setup_url"`
	WebhookURL         string            `json:"webhook_url"`
	WebhookActive      bool              `json:"webhook_active"`
	WebhookSecret      string            `json:"webhook_secret"`
	Visibility         string            `json:"visibility"`
	DefaultPermissions map[string]string `json:"default_permissions"`
	DefaultEvents      []string          `json:"default_events"`
}

// EditSlithubAppOption changes an installable app; absent fields stay (BR-API-04-001, -002)
type EditSlithubAppOption struct {
	Name               *string            `json:"name"`
	Description        *string            `json:"description"`
	RedirectURIs       *[]string          `json:"redirect_uris"`
	SetupURL           *string            `json:"setup_url"`
	WebhookURL         *string            `json:"webhook_url"`
	WebhookActive      *bool              `json:"webhook_active"`
	WebhookSecret      *string            `json:"webhook_secret"`
	Visibility         *string            `json:"visibility"`
	DefaultPermissions *map[string]string `json:"default_permissions"`
	DefaultEvents      *[]string          `json:"default_events"`
}

// SlithubApp is an installable app; managers see every field
type SlithubApp struct {
	ID                 int64             `json:"id"`
	Name               string            `json:"name"`
	Description        string            `json:"description"`
	Owner              SlithubAppUser    `json:"owner"`
	RedirectURIs       []string          `json:"redirect_uris,omitempty"`
	SetupURL           string            `json:"setup_url"`
	WebhookURL         string            `json:"webhook_url,omitempty"`
	WebhookActive      bool              `json:"webhook_active"`
	Visibility         string            `json:"visibility"`
	DefaultPermissions map[string]string `json:"default_permissions"`
	DefaultEvents      []string          `json:"default_events"`
	AvailableEvents    []string          `json:"available_events"`
	BotUser            SlithubAppUser    `json:"bot_user"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
	// swagger:strfmt date-time
	Updated time.Time `json:"updated_at"`
}

// CreateSlithubInstallationOption installs an app on chosen repositories (BR-API-04-005)
type CreateSlithubInstallationOption struct {
	// required: true
	AppID        int64    `json:"app_id"`
	Repositories []string `json:"repositories"`
}

// SlithubAppInstallation is an installation of an app on an account or the instance
type SlithubAppInstallation struct {
	ID                 int64             `json:"id"`
	AppID              int64             `json:"app_id"`
	Account            *SlithubAppUser   `json:"account"`
	Target             string            `json:"target"`
	Repositories       []string          `json:"repositories"`
	ActivePermissions  map[string]string `json:"active_permissions"`
	PendingPermissions map[string]string `json:"pending_permissions"`
	Events             []string          `json:"events"`
	// RateLimit is the current hourly API limit of this installation; 0 = not limited (BR-PLANS-06-001).
	RateLimit     int64  `json:"rate_limit"`
	SetupRedirect string `json:"setup_redirect,omitempty"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
}

// SlithubAppInstallRequest is a request to install an app in an organisation
type SlithubAppInstallRequest struct {
	ID           int64          `json:"id"`
	AppID        int64          `json:"app_id"`
	AppName      string         `json:"app_name"`
	Requester    SlithubAppUser `json:"requester"`
	Repositories []string       `json:"repositories"`
	Status       string         `json:"status"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
}

// SlithubAppKey is a stored public key of an app
type SlithubAppKey struct {
	ID          int64  `json:"id"`
	Fingerprint string `json:"fingerprint"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
}

// SlithubAppKeyCreated is a new key with its private key, shown once
type SlithubAppKeyCreated struct {
	SlithubAppKey
	PrivateKey string `json:"private_key"`
}

// CreateSlithubAppTokenOption narrows an installation token (BR-API-04-007)
type CreateSlithubAppTokenOption struct {
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
}

// SlithubAppToken is a minted installation token, shown once
type SlithubAppToken struct {
	Token string `json:"token"`
	// swagger:strfmt date-time
	ExpiresAt    time.Time         `json:"expires_at"`
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
}

// SlithubAppDelivery is one webhook delivery of an app
type SlithubAppDelivery struct {
	ID           int64  `json:"id"`
	UUID         string `json:"uuid"`
	Event        string `json:"event"`
	RepositoryID int64  `json:"repository_id"`
	IsDelivered  bool   `json:"is_delivered"`
	IsSucceed    bool   `json:"is_succeed"`
	StatusCode   int    `json:"status_code"`
	// swagger:strfmt date-time
	DeliveredAt *time.Time `json:"delivered_at"`
}
