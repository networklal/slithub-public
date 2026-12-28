// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/credential and models/slithub/serviceaccount (contract S15 section 3).
type v15TokenRecord struct {
	TokenID      int64  `xorm:"pk"`
	Description  string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	RevokedUnix  int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	RevokedBy    int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokeReason string `xorm:"VARCHAR(32) NOT NULL DEFAULT ''"`
}

func (v15TokenRecord) TableName() string { return "slithub_token_record" }

type v15TokenUse struct {
	ID       int64  `xorm:"pk autoincr"`
	TokenID  int64  `xorm:"UNIQUE(ti) INDEX NOT NULL"`
	IP       string `xorm:"UNIQUE(ti) VARCHAR(64) NOT NULL"`
	UsedUnix int64  `xorm:"NOT NULL"`
}

func (v15TokenUse) TableName() string { return "slithub_token_use" }

type v15ServiceAccount struct {
	UserID      int64  `xorm:"pk"`
	Level       string `xorm:"VARCHAR(16) NOT NULL"`
	OrgID       int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	RepoID      int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	CreatedBy   int64  `xorm:"NOT NULL"`
	CreatedUnix int64  `xorm:"NOT NULL"`
}

func (v15ServiceAccount) TableName() string { return "slithub_service_account" }

func v15CreateTokenTables(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v15TokenRecord), new(v15TokenUse), new(v15ServiceAccount))
}
