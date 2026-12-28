// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/grouptransfer.Job (contract S44 section 3, BR-ORG-01-034).
type v38GroupTransfer struct {
	ID          int64  `xorm:"pk autoincr"`
	OrgID       int64  `xorm:"NOT NULL INDEX"`
	DoerID      int64  `xorm:"NOT NULL"`
	OldParentID int64  `xorm:"NOT NULL"`
	NewParentID int64  `xorm:"NOT NULL"`
	NewName     string `xorm:"VARCHAR(40) NOT NULL"`
	OldPath     string `xorm:"VARCHAR(820) NOT NULL"`
	NewPath     string `xorm:"VARCHAR(820) NOT NULL"`
	Status      string `xorm:"VARCHAR(16) NOT NULL INDEX"`
	Step        int    `xorm:"NOT NULL"`
	Rule        string `xorm:"VARCHAR(64)"`
	Message     string `xorm:"TEXT"`
	CreatedUnix int64  `xorm:"NOT NULL"`
	UpdatedUnix int64  `xorm:"NOT NULL"`
	StartedUnix int64  `xorm:"NOT NULL"`
}

func (v38GroupTransfer) TableName() string { return "slithub_group_transfer" }

func v38CreateGroupTransfer(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v38GroupTransfer))
}
