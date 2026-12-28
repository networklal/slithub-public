// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-GOV-02-021

import "time"

// SlithubCreateAuditStreamOption registers an audit stream receiver
type SlithubCreateAuditStreamOption struct {
	// absolute http or https URL without user name or password
	// required: true
	URL string `json:"url" binding:"Required"`
	// audit action identifiers to send; empty sends every event
	Actions []string `json:"actions"`
	// default true
	Active *bool `json:"active"`
}

// SlithubEditAuditStreamOption changes an audit stream receiver; active true also resumes a paused receiver
type SlithubEditAuditStreamOption struct {
	URL     *string   `json:"url"`
	Actions *[]string `json:"actions"`
	Active  *bool     `json:"active"`
}

// SlithubAuditStream is an audit stream receiver
type SlithubAuditStream struct {
	ID int64 `json:"id"`
	// full path of the group; empty for an instance receiver
	Group   string   `json:"group"`
	URL     string   `json:"url"`
	Actions []string `json:"actions"`
	Active  bool     `json:"active"`
	// active, retrying, paused or inactive
	Status          string     `json:"status"`
	CursorSeq       int64      `json:"cursor_seq"`
	FailCount       int        `json:"fail_count"`
	NextAttemptAt   *time.Time `json:"next_attempt_at"`
	LastSuccessAt   *time.Time `json:"last_success_at"`
	LastFailureAt   *time.Time `json:"last_failure_at"`
	LastStatusCode  int        `json:"last_status_code"`
	LastError       string     `json:"last_error"`
	DeliveredEvents int64      `json:"delivered_events"`
	CreatedBy       string     `json:"created_by"`
	Created         time.Time  `json:"created"`
	Updated         time.Time  `json:"updated"`
	// signing secret, 64 hex characters; returned only by create and rotate_secret
	Secret string `json:"secret,omitempty"`
}
