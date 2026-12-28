// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-04-003

import "time"

// SlithubSecretAlert is a secret-scanning alert of a repository; it never holds the secret value
type SlithubSecretAlert struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	CommitSHA string `json:"commit_sha"`
	Path      string `json:"path"`
	Pattern   string `json:"pattern"`
	// Author is the login of the pushing account, empty when unknown or for a manual alert
	Author string `json:"author"`
	State  string `json:"state"`
	// swagger:strfmt date-time
	Created time.Time `json:"created"`
	// swagger:strfmt date-time
	Updated time.Time `json:"updated"`
}

// SlithubCreateSecretAlertOption creates a manual alert
type SlithubCreateSecretAlertOption struct {
	// required: true
	Title string `json:"title" binding:"Required;MaxSize(255)"`
	// open (default), dismissed or resolved
	State string `json:"state"`
}

// SlithubEditSecretAlertOption changes the state of an alert
type SlithubEditSecretAlertOption struct {
	// required: true
	State string `json:"state" binding:"Required"`
}

// SlithubSecuritySettings are the security settings of a repository
type SlithubSecuritySettings struct {
	SecretScanning bool `json:"secret_scanning"`
}

// SlithubEditSecuritySettingsOption changes the security settings of a repository
type SlithubEditSecuritySettingsOption struct {
	// required: true
	SecretScanning *bool `json:"secret_scanning"`
}
