// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/scanfinding.Finding (contract W18-CR02c 4.1).
type v52ScanFinding struct {
	ID          int64  `xorm:"pk autoincr"`
	RepoID      int64  `xorm:"INDEX(repo_commit) NOT NULL"`
	CommitSHA   string `xorm:"VARCHAR(64) INDEX(repo_commit) NOT NULL"`
	Tool        string `xorm:"VARCHAR(255) NOT NULL"`
	RuleID      string `xorm:"VARCHAR(255) NOT NULL"`
	Level       string `xorm:"VARCHAR(10) NOT NULL"`
	Path        string `xorm:"TEXT NOT NULL"`
	StartLine   int    `xorm:"INT NOT NULL"`
	EndLine     int    `xorm:"INT NOT NULL"`
	Message     string `xorm:"TEXT NOT NULL"`
	Description string `xorm:"TEXT NOT NULL"`
	CreatedUnix int64  `xorm:"created NOT NULL"`
}

func (v52ScanFinding) TableName() string { return "slithub_scan_finding" }

func v52CreateScanFinding(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v52ScanFinding))
}
