// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/secalert.Alert and Setting (contract S37 section 3).
type v33SecretAlert struct {
	ID          int64  `xorm:"pk autoincr"`
	RepoID      int64  `xorm:"NOT NULL INDEX(r)"`
	State       string `xorm:"VARCHAR(10) NOT NULL INDEX(r)"`
	Kind        string `xorm:"VARCHAR(10) NOT NULL"`
	Title       string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CommitSHA   string `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	Path        string `xorm:"TEXT"`
	Pattern     string `xorm:"VARCHAR(50) NOT NULL DEFAULT ''"`
	AuthorID    int64  `xorm:"NOT NULL DEFAULT 0 INDEX"`
	CreatedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	StateBy     int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64
	UpdatedUnix int64
}

func (v33SecretAlert) TableName() string { return "slithub_secret_alert" }

type v33SecuritySetting struct {
	RepoID         int64 `xorm:"pk"`
	SecretScanning bool  `xorm:"NOT NULL DEFAULT false"`
	UpdatedBy      int64 `xorm:"NOT NULL DEFAULT 0"`
	UpdatedUnix    int64
}

func (v33SecuritySetting) TableName() string { return "slithub_security_setting" }

func v33CreateSecretAlerts(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v33SecretAlert), new(v33SecuritySetting))
}
