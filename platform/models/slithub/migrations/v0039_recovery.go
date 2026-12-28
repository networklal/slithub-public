// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/recovery.Setup and Code (contract S46 section 3.1, BR-IAM-03-023).
type v39RecoverySetup struct {
	ID               int64  `xorm:"pk autoincr"`
	Shortcode        string `xorm:"VARCHAR(8) UNIQUE NOT NULL"`
	UserID           int64  `xorm:"INDEX NOT NULL"`
	CodesCreatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	DisabledSources  string `xorm:"TEXT NOT NULL DEFAULT ''"`
	CreatedUnix      int64  `xorm:"created"`
}

func (v39RecoverySetup) TableName() string { return "slithub_recovery_setup" }

type v39RecoveryCode struct {
	ID          int64  `xorm:"pk autoincr"`
	UserID      int64  `xorm:"INDEX NOT NULL"`
	Hash        string `xorm:"TEXT NOT NULL"`
	Salt        string `xorm:"VARCHAR(32) NOT NULL"`
	Algo        string `xorm:"VARCHAR(255) NOT NULL"`
	UsedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64  `xorm:"created"`
}

func (v39RecoveryCode) TableName() string { return "slithub_recovery_code" }

func v39CreateRecovery(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v39RecoverySetup), new(v39RecoveryCode))
}
