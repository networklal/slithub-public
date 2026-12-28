// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/team (contract S14 section 3).
type v13TeamMaintainer struct {
	ID          int64 `xorm:"pk autoincr"`
	TeamID      int64 `xorm:"UNIQUE(tm) NOT NULL"`
	UID         int64 `xorm:"UNIQUE(tm) INDEX NOT NULL"`
	OrgID       int64 `xorm:"INDEX NOT NULL"`
	CreatedUnix int64 `xorm:"created"`
}

func (v13TeamMaintainer) TableName() string { return "slithub_team_maintainer" }

type v13TeamParent struct {
	TeamID      int64 `xorm:"pk"`
	ParentID    int64 `xorm:"INDEX NOT NULL"`
	OrgID       int64 `xorm:"INDEX NOT NULL"`
	UpdatedUnix int64 `xorm:"updated"`
}

func (v13TeamParent) TableName() string { return "slithub_team_parent" }

type v13OrgRepoRole struct {
	ID          int64 `xorm:"pk autoincr"`
	OrgID       int64 `xorm:"UNIQUE(r) NOT NULL"`
	UID         int64 `xorm:"UNIQUE(r) INDEX NOT NULL"`
	Mode        int   `xorm:"NOT NULL"`
	UpdatedBy   int64 `xorm:""`
	UpdatedUnix int64 `xorm:"updated"`
}

func (v13OrgRepoRole) TableName() string { return "slithub_org_repo_role" }

func v13CreateTeamRoles(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v13TeamMaintainer), new(v13TeamParent), new(v13OrgRepoRole))
}
