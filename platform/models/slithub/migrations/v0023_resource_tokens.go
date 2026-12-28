// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of models/slithub/tokenscope (contract S26 section 3; number 21 in the contract, 23 as the next free
// one at writing, renumbered at merge, R4).
type v23TokenRestriction struct {
	TokenID     int64 `xorm:"pk"`
	OwnerID     int64 `xorm:"INDEX NOT NULL"`
	CreatedBy   int64 `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix int64 `xorm:"NOT NULL"`
}

func (v23TokenRestriction) TableName() string { return "slithub_token_restriction" }

type v23TokenRestrictionRepo struct {
	ID      int64 `xorm:"pk autoincr"`
	TokenID int64 `xorm:"NOT NULL UNIQUE(token_repo)"`
	RepoID  int64 `xorm:"NOT NULL UNIQUE(token_repo) INDEX"`
}

func (v23TokenRestrictionRepo) TableName() string { return "slithub_token_restriction_repo" }

type v23ResourceToken struct {
	UserID      int64  `xorm:"pk"`
	Kind        string `xorm:"VARCHAR(16) NOT NULL"`
	Role        string `xorm:"VARCHAR(16) NOT NULL"`
	OrgID       int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	RepoID      int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	TeamID      int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedBy   int64  `xorm:"NOT NULL"`
	CreatedUnix int64  `xorm:"NOT NULL"`
}

func (v23ResourceToken) TableName() string { return "slithub_resource_token" }

func v23CreateResourceTokens(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v23TokenRestriction), new(v23TokenRestrictionRepo), new(v23ResourceToken))
}
