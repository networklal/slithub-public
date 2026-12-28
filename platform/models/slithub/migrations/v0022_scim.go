// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v22SCIMMapping is a frozen copy of models/slithub/scim.Mapping (contract S24 section 3; number 20 in the contract,
// 22 as the next free one at writing, renumbered at merge, R4).
type v22SCIMMapping struct {
	ID                 int64  `xorm:"pk autoincr"`
	Kind               string `xorm:"VARCHAR(8) NOT NULL UNIQUE(kind_local) INDEX(kind_external)"`
	LocalID            int64  `xorm:"NOT NULL UNIQUE(kind_local)"`
	ExternalID         string `xorm:"VARCHAR(255) NOT NULL DEFAULT '' INDEX(kind_external)"`
	UserName           string `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	TokenID            int64  `xorm:"NOT NULL DEFAULT 0"`
	DeprovisionedUnix  int64  `xorm:"NOT NULL DEFAULT 0"`
	PriorProhibitLogin bool   `xorm:"NOT NULL DEFAULT false"`
	CreatedUnix        int64  `xorm:"NOT NULL"`
	UpdatedUnix        int64  `xorm:"NOT NULL"`
}

func (v22SCIMMapping) TableName() string { return "slithub_scim_mapping" }

func v22CreateSCIM(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v22SCIMMapping))
}
