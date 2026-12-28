// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copies of the contract S1 tables (models/slithub/credential, models/slithub/identity).
type v5TokenExpiry struct {
	TokenID     int64 `xorm:"pk"`
	ExpiresUnix int64 `xorm:"NOT NULL INDEX"`
}

func (v5TokenExpiry) TableName() string { return "slithub_token_expiry" }

type v5KeyExpiry struct {
	KeyID       int64 `xorm:"pk"`
	ExpiresUnix int64 `xorm:"NOT NULL"`
}

func (v5KeyExpiry) TableName() string { return "slithub_key_expiry" }

type v5PendingSignup struct {
	UserID   int64 `xorm:"pk"`
	HeldUnix int64 `xorm:"NOT NULL"`
}

func (v5PendingSignup) TableName() string { return "slithub_pending_signup" }

type v5GitSession struct {
	UserID       int64 `xorm:"pk"`
	VerifiedUnix int64 `xorm:"NOT NULL"`
}

func (v5GitSession) TableName() string { return "slithub_git_session" }

type v5DeletedBotEmail struct {
	ID          int64  `xorm:"pk autoincr"`
	LowerEmail  string `xorm:"VARCHAR(255) NOT NULL UNIQUE"`
	UserID      int64  `xorm:"NOT NULL"`
	DeletedUnix int64  `xorm:"NOT NULL"`
}

func (v5DeletedBotEmail) TableName() string { return "slithub_deleted_bot_email" }

func v5CreateIdentityTables(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v5TokenExpiry), new(v5KeyExpiry), new(v5PendingSignup), new(v5GitSession), new(v5DeletedBotEmail))
}
