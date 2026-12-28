// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v3Setting is a frozen copy of models/slithub/setting.Setting (F3 contract section 3).
type v3Setting struct {
	ID          int64  `xorm:"pk autoincr"`
	ScopeKind   string `xorm:"VARCHAR(16) NOT NULL UNIQUE(s)"`
	ScopeID     int64  `xorm:"NOT NULL UNIQUE(s)"`
	SettingKey  string `xorm:"VARCHAR(128) NOT NULL UNIQUE(s)"`
	Value       string `xorm:"TEXT NOT NULL"`
	Locked      bool   `xorm:"NOT NULL DEFAULT false"`
	UpdatedBy   int64  `xorm:"NOT NULL"`
	UpdatedUnix int64  `xorm:"NOT NULL"`
}

func (v3Setting) TableName() string { return "slithub_setting" }

func v3CreateSetting(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v3Setting))
}
