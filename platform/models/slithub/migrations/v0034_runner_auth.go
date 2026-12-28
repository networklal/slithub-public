// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/runner.Auth (contract S39 section 3).
type v34RunnerAuth struct {
	RunnerID       int64  `xorm:"pk"`
	TokenLastEight string `xorm:"VARCHAR(8) NOT NULL INDEX"`
	CreatedBy      int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	RegisteredUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	RotatedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix    int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v34RunnerAuth) TableName() string { return "slithub_runner_auth" }

func v34CreateRunnerAuth(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v34RunnerAuth))
}
