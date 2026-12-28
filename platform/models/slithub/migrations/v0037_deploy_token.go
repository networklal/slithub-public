// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/deploytoken.Side (contract S43 section 3, BR-IAM-05-020).
type v37DeployToken struct {
	ID          int64  `xorm:"pk autoincr"`
	KeyID       int64  `xorm:"NOT NULL UNIQUE"`
	OwnerID     int64  `xorm:"NOT NULL DEFAULT 0 INDEX"`
	Username    string `xorm:"VARCHAR(50) NOT NULL DEFAULT ''"`
	Scopes      string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	ExpiresUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	SecretEnc   string `xorm:"TEXT NOT NULL DEFAULT ''"`
}

func (v37DeployToken) TableName() string { return "slithub_deploy_token" }

func v37CreateDeployToken(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v37DeployToken))
}
