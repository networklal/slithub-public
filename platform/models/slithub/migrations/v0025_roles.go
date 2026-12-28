// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/role (contract S29 section 3).
type v25Role struct {
	ID          int64  `xorm:"pk autoincr"`
	Scope       string `xorm:"VARCHAR(10) NOT NULL UNIQUE(n) INDEX(o)"`
	OwnerID     int64  `xorm:"NOT NULL UNIQUE(n) INDEX(o)"`
	Name        string `xorm:"VARCHAR(50) NOT NULL"`
	LowerName   string `xorm:"VARCHAR(50) NOT NULL UNIQUE(n)"`
	BaseRole    string `xorm:"VARCHAR(20) NOT NULL"`
	Permissions string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CreatedBy   int64
	CreatedUnix int64
	UpdatedUnix int64
}

func (v25Role) TableName() string { return "slithub_role" }

type v25RoleAssignment struct {
	ID            int64  `xorm:"pk autoincr"`
	TargetType    string `xorm:"VARCHAR(10) NOT NULL UNIQUE(a) INDEX(t)"`
	TargetID      int64  `xorm:"NOT NULL UNIQUE(a) INDEX(t)"`
	PrincipalType string `xorm:"VARCHAR(10) NOT NULL UNIQUE(a) INDEX(p)"`
	PrincipalID   int64  `xorm:"NOT NULL UNIQUE(a) INDEX(p)"`
	RoleKey       string `xorm:"VARCHAR(20) NOT NULL DEFAULT ''"`
	RoleID        int64  `xorm:"NOT NULL DEFAULT 0 INDEX"`
	CreatedBy     int64
	CreatedUnix   int64
}

func (v25RoleAssignment) TableName() string { return "slithub_role_assignment" }

func v25CreateRoles(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v25Role), new(v25RoleAssignment))
}
