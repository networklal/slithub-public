// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/deploytoken.Side with regenerated_unix (contract X18a 4.1). Existing rows read 0:
// never regenerated, so their registry JWTs keep working.
type v45DeployToken struct {
	ID              int64  `xorm:"pk autoincr"`
	KeyID           int64  `xorm:"NOT NULL UNIQUE"`
	OwnerID         int64  `xorm:"NOT NULL DEFAULT 0 INDEX"`
	Username        string `xorm:"VARCHAR(50) NOT NULL DEFAULT ''"`
	Scopes          string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	ExpiresUnix     int64  `xorm:"NOT NULL DEFAULT 0"`
	SecretEnc       string `xorm:"TEXT NOT NULL DEFAULT ''"`
	RegeneratedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v45DeployToken) TableName() string { return "slithub_deploy_token" }

func v45DeployTokenRegenerated(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v45DeployToken))
}
