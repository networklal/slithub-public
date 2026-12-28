// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v21UserClass is a frozen copy of models/slithub/userclass.UserClass (contract S27 section 3; migration 21 at
// writing, renumbered at merge, R4).
type v21UserClass struct {
	UserID      int64  `xorm:"pk"`
	Class       string `xorm:"VARCHAR(16) NOT NULL"`
	UpdatedUnix int64  `xorm:"NOT NULL"`
}

func (v21UserClass) TableName() string { return "slithub_user_class" }

func v21CreateUserClass(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v21UserClass))
}
