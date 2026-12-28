// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-IAM-06-013

import "time"

// SlithubImportedIdentity names a person known only from an import: source service type, host and author ID
type SlithubImportedIdentity struct {
	// a migration service name such as github, gitlab or gitea
	ServiceType string `json:"service_type"`
	// host as the repository's original URL gives it, for example gitlab.example.com:8443
	OriginalHost string `json:"original_host"`
	// author ID at the source, above 0
	OriginalAuthorID int64 `json:"original_author_id"`
}

// SlithubCreateErasureOption submits an account deletion or erasure request
type SlithubCreateErasureOption struct {
	// delete or erase
	// required: true
	Kind string `json:"kind" binding:"Required"`
	// subject account ID; give this or imported
	UserID int64 `json:"user_id"`
	// imported identity (kind erase only)
	Imported *SlithubImportedIdentity `json:"imported"`
	// delete owned repositories, packages, comments, reactions and opened issues as well
	DeleteContributions bool `json:"delete_contributions"`
}

// SlithubErasureStep is a step that ran before a failure and is not undone by cancel
type SlithubErasureStep struct {
	Step  string `json:"step"`
	Count int64  `json:"count"`
}

// SlithubErasureReport counts what a request changed
type SlithubErasureReport struct {
	AccountDeleted            bool                 `json:"account_deleted"`
	IssuesDeleted             int64                `json:"issues_deleted"`
	AuditEventsPseudonymised  int64                `json:"audit_events_pseudonymised"`
	ImportedRowsPseudonymised int64                `json:"imported_rows_pseudonymised"`
	TrackedTimesRemoved       int64                `json:"tracked_times_removed"`
	EmailsMapped              int64                `json:"emails_mapped"`
	TokensLinkedOnly          int64                `json:"tokens_linked_only"`
	Cleaners                  []string             `json:"cleaners"`
	Irreversible              []SlithubErasureStep `json:"irreversible"`
	PasswordResetRequired     bool                 `json:"password_reset_required"`
	Warnings                  []string             `json:"warnings"`
}

// SlithubErasure is an account deletion or erasure request and its report
type SlithubErasure struct {
	ID int64 `json:"id"`
	// delete or erase
	Kind string `json:"kind"`
	// user or imported
	SubjectType string `json:"subject_type"`
	UserID      int64  `json:"user_id"`
	Pseudonym   string `json:"pseudonym"`
	// pending, running, done, failed or cancelled
	State               string `json:"state"`
	DeleteContributions bool   `json:"delete_contributions"`
	SelfService         bool   `json:"self_service"`
	RequestedBy         int64  `json:"requested_by"`
	// swagger:strfmt date-time
	RequestedAt *time.Time `json:"requested_at"`
	// swagger:strfmt date-time
	DueAt *time.Time `json:"due_at"`
	// swagger:strfmt date-time
	CompletedAt *time.Time           `json:"completed_at"`
	Failure     string               `json:"failure"`
	Report      SlithubErasureReport `json:"report"`
	Kept        []string             `json:"kept"`
}
