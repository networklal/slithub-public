// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/backup.Run (contract S38 section 3).
type v31BackupRun struct {
	ID             int64  `xorm:"pk autoincr"`
	Trigger        string `xorm:"VARCHAR(16) NOT NULL"`
	Status         string `xorm:"VARCHAR(16) NOT NULL"`
	RunningSlot    *int64 `xorm:"UNIQUE NULL"`
	DoerID         int64  `xorm:"NOT NULL DEFAULT 0"`
	StartedUnix    int64  `xorm:"NOT NULL INDEX"`
	FinishedUnix   int64  `xorm:"NOT NULL DEFAULT 0"`
	Size           int64  `xorm:"NOT NULL DEFAULT 0"`
	Snapshot       string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	Error          string `xorm:"TEXT NOT NULL DEFAULT ''"`
	ManifestSHA256 string `xorm:"'manifest_sha256' VARCHAR(64) NOT NULL DEFAULT ''"`
	RemovedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v31BackupRun) TableName() string { return "slithub_backup_run" }

func v31CreateBackupRun(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v31BackupRun))
}
