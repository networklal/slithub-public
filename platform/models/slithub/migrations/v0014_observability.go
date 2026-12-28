// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v14Alert and v14ObsCursor are frozen copies of models/slithub/obs (contract S12 section 3).
type v14Alert struct {
	ID           int64  `xorm:"pk autoincr"`
	Rule         string `xorm:"VARCHAR(64) NOT NULL INDEX(rule_state)"`
	State        string `xorm:"VARCHAR(16) NOT NULL INDEX(rule_state)"`
	Value        int64  `xorm:"NOT NULL DEFAULT 0"`
	Threshold    int64  `xorm:"NOT NULL DEFAULT 0"`
	FiredUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	LastSeenUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	ResolvedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v14Alert) TableName() string { return "slithub_alert" }

type v14ObsCursor struct {
	Name        string `xorm:"pk VARCHAR(64)"`
	Seq         int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v14ObsCursor) TableName() string { return "slithub_obs_cursor" }

func v14CreateObservability(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v14Alert), new(v14ObsCursor))
}
