// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/ssoenforce.Revocation (contract S41 section 3, BR-IAM-06-029).
type v35SSORevocation struct {
	ID           int64  `xorm:"pk autoincr"`
	OwnerID      int64  `xorm:"NOT NULL UNIQUE(owner_kind_cred)"`
	Kind         string `xorm:"VARCHAR(16) NOT NULL UNIQUE(owner_kind_cred)"`
	CredentialID int64  `xorm:"NOT NULL UNIQUE(owner_kind_cred)"`
	UserID       int64  `xorm:"NOT NULL INDEX"`
	Fingerprint  string `xorm:"VARCHAR(255) NOT NULL DEFAULT '' INDEX"`
	RevokedBy    int64  `xorm:"NOT NULL DEFAULT 0"`
	RevokedUnix  int64  `xorm:"NOT NULL"`
}

func (v35SSORevocation) TableName() string { return "slithub_sso_revocation" }

func v35CreateSSORevocation(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v35SSORevocation))
}
