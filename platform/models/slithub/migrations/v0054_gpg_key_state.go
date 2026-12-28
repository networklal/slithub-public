// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/gpgkeystate.Revocation (contract W18-REPO06b amendment 3).
type v54GPGKeyRevocation struct {
	ID           int64  `xorm:"pk autoincr"`
	PrimaryKeyID string `xorm:"CHAR(16) UNIQUE(pair) NOT NULL"`
	KeyID        string `xorm:"CHAR(16) UNIQUE(pair) NOT NULL"`
	OwnerID      int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	RevokedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v54GPGKeyRevocation) TableName() string { return "slithub_gpg_key_revocation" }

// Frozen copy of models/slithub/gpgkeystate.VerifiedObject (contract W18-REPO06b D6).
type v54GPGVerifiedObject struct {
	ID           int64  `xorm:"pk autoincr"`
	KeyID        string `xorm:"CHAR(16) UNIQUE(key_object) NOT NULL"`
	PrimaryKeyID string `xorm:"CHAR(16) NOT NULL"`
	OwnerID      int64  `xorm:"INDEX NOT NULL DEFAULT 0"`
	ObjectID     string `xorm:"VARCHAR(64) UNIQUE(key_object) NOT NULL"`
	Fingerprint  string `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	Email        string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CreatedUnix  int64  `xorm:"created NOT NULL DEFAULT 0"`
}

func (v54GPGVerifiedObject) TableName() string { return "slithub_gpg_verified_object" }

func v54CreateGPGKeyState(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v54GPGKeyRevocation), new(v54GPGVerifiedObject))
}
