// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-MIG-01-013

import "time"

// SlithubImportStatus is the state of an import (BR-MIG-01-013).
type SlithubImportStatus struct {
	// enum: ["queued","running","finished","failed","cancelled"]
	Status  string `json:"status"`
	Message string `json:"message"`
	// swagger:strfmt date-time
	StartedAt *time.Time `json:"started_at"`
	// swagger:strfmt date-time
	FinishedAt *time.Time `json:"finished_at"`
}

// SlithubImportStarted is the answer of an import start: the repository with the state of its import.
type SlithubImportStarted struct {
	*Repository
	MigrationStatus *SlithubImportStatus `json:"migration_status"`
	ImportSource    string               `json:"import_source"`
}
