// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v20KeyUsage is a frozen copy of models/slithub/keyusage.KeyUsage (contract S25 section 3).
type v20KeyUsage struct {
	KeyID       int64  `xorm:"pk"`
	Usage       string `xorm:"VARCHAR(16) NOT NULL"`
	CreatedUnix int64  `xorm:"created"`
}

func (v20KeyUsage) TableName() string { return "slithub_key_usage" }

func v20CreateKeyUsage(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v20KeyUsage))
}
