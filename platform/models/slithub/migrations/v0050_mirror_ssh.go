// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/mirror.MirrorSSH (contract W18-REPO03b D14).
type v50MirrorSSH struct {
	ID           int64  `xorm:"pk autoincr"`
	PushMirrorID int64  `xorm:"UNIQUE NOT NULL"`
	RepoID       int64  `xorm:"INDEX NOT NULL"`
	PublicKey    string `xorm:"TEXT NOT NULL"`
	PrivateKey   string `xorm:"TEXT NOT NULL"`
	Host         string `xorm:"VARCHAR(255) NOT NULL"`
	Port         string `xorm:"VARCHAR(5) NOT NULL"`
	HostKey      string `xorm:"TEXT"`
	Fingerprint  string `xorm:"VARCHAR(64)"`
	Source       string `xorm:"VARCHAR(10)"`
	AcceptedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	AcceptedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix  int64  `xorm:"created NOT NULL"`
}

func (v50MirrorSSH) TableName() string { return "slithub_mirror_ssh" }

func v50CreateMirrorSSH(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v50MirrorSSH))
}
