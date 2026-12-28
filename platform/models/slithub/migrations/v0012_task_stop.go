// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v12TaskStop is a frozen copy of models/slithub/runner.TaskStop (S10 contract section 3).
type v12TaskStop struct {
	JobID       int64  `xorm:"pk"`
	TaskID      int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	Rule        string `xorm:"VARCHAR(64) NOT NULL"`
	CreatedUnix int64  `xorm:"NOT NULL"`
}

func (v12TaskStop) TableName() string { return "slithub_task_stop" }

func v12CreateTaskStop(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v12TaskStop))
}
