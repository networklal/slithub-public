// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v24SCIMMapping adds prior_is_active to slithub_scim_mapping (contract X11 section 3, X11-32); existing rows read
// true, the behaviour before the column.
type v24SCIMMapping struct {
	ID            int64 `xorm:"pk autoincr"`
	PriorIsActive bool  `xorm:"NOT NULL DEFAULT true"`
}

func (v24SCIMMapping) TableName() string { return "slithub_scim_mapping" }

func v24AddSCIMPriorActive(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v24SCIMMapping))
}
