// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/role DirGroup, DirMember and models/slithub/outside Snapshot (contract S32
// section 3).
type v28DirGroup struct {
	ID          int64  `xorm:"pk autoincr"`
	SourceID    int64  `xorm:"NOT NULL UNIQUE(s) INDEX"`
	LowerName   string `xorm:"VARCHAR(255) NOT NULL UNIQUE(s)"`
	Name        string `xorm:"VARCHAR(255) NOT NULL"`
	CreatedBy   int64
	CreatedUnix int64
}

func (v28DirGroup) TableName() string { return "slithub_role_dirgroup" }

type v28DirMember struct {
	ID         int64 `xorm:"pk autoincr"`
	DirgroupID int64 `xorm:"NOT NULL UNIQUE(m) INDEX"`
	UserID     int64 `xorm:"NOT NULL UNIQUE(m) INDEX"`
	SyncedUnix int64
}

func (v28DirMember) TableName() string { return "slithub_role_dirmember" }

type v28Snapshot struct {
	ID          int64  `xorm:"pk autoincr"`
	Kind        string `xorm:"VARCHAR(12) NOT NULL UNIQUE(k)"`
	OrgID       int64  `xorm:"NOT NULL UNIQUE(k)"`
	RepoID      int64  `xorm:"NOT NULL UNIQUE(k)"`
	UserID      int64  `xorm:"NOT NULL UNIQUE(k) INDEX"`
	Reason      string `xorm:"VARCHAR(10) NOT NULL"`
	Data        string `xorm:"TEXT NOT NULL"`
	CreatedUnix int64  `xorm:"NOT NULL INDEX"`
}

func (v28Snapshot) TableName() string { return "slithub_access_snapshot" }

func v28CreateRoleDirgroupsSnapshots(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v28DirGroup), new(v28DirMember), new(v28Snapshot))
}
