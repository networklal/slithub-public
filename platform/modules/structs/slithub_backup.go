// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-ADMIN-06-007

import "time"

// SlithubBackupSettings are the built-in backup settings: the stored values ("" when unset) and the effective volume
type SlithubBackupSettings struct {
	VolumePath          string `json:"volume_path"`
	EffectiveVolumePath string `json:"effective_volume_path"`
	Schedule            string `json:"schedule"`
	KeepTime            string `json:"keep_time"`
}

// SlithubBackupSettingsOption changes the backup settings; an absent field stays, "" unsets the key
type SlithubBackupSettingsOption struct {
	VolumePath *string `json:"volume_path"`
	Schedule   *string `json:"schedule"`
	KeepTime   *string `json:"keep_time"`
}

// SlithubBackupRun is one run of the built-in backup service
type SlithubBackupRun struct {
	ID      int64  `json:"id"`
	Trigger string `json:"trigger"`
	Status  string `json:"status"`
	// swagger:strfmt date-time
	StartedAt time.Time `json:"started_at"`
	// swagger:strfmt date-time
	FinishedAt *time.Time `json:"finished_at"`
	Size       int64      `json:"size"`
	Snapshot   string     `json:"snapshot"`
	Error      string     `json:"error"`
	Removed    bool       `json:"removed"`
}
