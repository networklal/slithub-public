// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/adminmode (contract S36 section 3).
type v30BlockMessage struct {
	UserID      int64  `xorm:"pk"`
	Message     string `xorm:"VARCHAR(500) NOT NULL DEFAULT ''"`
	SetBy       int64  `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v30BlockMessage) TableName() string { return "slithub_block_message" }

type v30AdminMode struct {
	UserID      int64 `xorm:"pk"`
	Enabled     bool  `xorm:"NOT NULL DEFAULT false"`
	UpdatedUnix int64 `xorm:"NOT NULL DEFAULT 0"`
}

func (v30AdminMode) TableName() string { return "slithub_admin_mode" }

type v30AdminSession struct {
	ID          int64 `xorm:"pk autoincr"`
	UserID      int64 `xorm:"INDEX NOT NULL"`
	SessionID   int64 `xorm:"UNIQUE NOT NULL"`
	StartedUnix int64 `xorm:"NOT NULL"`
}

func (v30AdminSession) TableName() string { return "slithub_admin_session" }

func v30CreateAccountAdmin(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v30BlockMessage), new(v30AdminMode), new(v30AdminSession))
}
