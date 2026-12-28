// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/ssoenforce (contract S33 section 3).
type v29Enforcement struct {
	OwnerID      int64 `xorm:"pk"`
	EnforcedBy   int64 `xorm:"NOT NULL DEFAULT 0"`
	EnforcedUnix int64 `xorm:"NOT NULL"`
}

func (v29Enforcement) TableName() string { return "slithub_sso_enforcement" }

type v29Session struct {
	ID          int64 `xorm:"pk autoincr"`
	UserID      int64 `xorm:"NOT NULL UNIQUE(user_source)"`
	SourceID    int64 `xorm:"NOT NULL UNIQUE(user_source)"`
	ExpiresUnix int64 `xorm:"NOT NULL"`
	CreatedUnix int64 `xorm:"NOT NULL"`
}

func (v29Session) TableName() string { return "slithub_sso_session" }

type v29Authorization struct {
	ID           int64  `xorm:"pk autoincr"`
	OwnerID      int64  `xorm:"NOT NULL UNIQUE(owner_kind_cred)"`
	UserID       int64  `xorm:"NOT NULL INDEX"`
	Kind         string `xorm:"VARCHAR(16) NOT NULL UNIQUE(owner_kind_cred)"`
	CredentialID int64  `xorm:"NOT NULL UNIQUE(owner_kind_cred)"`
	CreatedBy    int64  `xorm:"NOT NULL"`
	CreatedUnix  int64  `xorm:"NOT NULL"`
}

func (v29Authorization) TableName() string { return "slithub_sso_authorization" }

type v29Removal struct {
	ID          int64  `xorm:"pk autoincr"`
	OwnerID     int64  `xorm:"NOT NULL UNIQUE(owner_user)"`
	UserID      int64  `xorm:"NOT NULL UNIQUE(owner_user)"`
	TeamIDs     string `xorm:"'team_ids' TEXT NOT NULL"`
	RemovedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	RemovedUnix int64  `xorm:"NOT NULL"`
}

func (v29Removal) TableName() string { return "slithub_sso_removal" }

func v29CreateSSOEnforcement(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v29Enforcement), new(v29Session), new(v29Authorization), new(v29Removal))
}
