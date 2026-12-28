// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// Frozen copy of models/slithub/ipallow.Entry (contract S47 section 3, BR-ORG-04-018).
type v41IPAllow struct {
	ID          int64              `xorm:"pk autoincr"`
	OwnerID     int64              `xorm:"NOT NULL INDEX UNIQUE(owner_cidr)"`
	CIDR        string             `xorm:"'cidr' VARCHAR(50) NOT NULL UNIQUE(owner_cidr)"`
	Description string             `xorm:"VARCHAR(255) NOT NULL DEFAULT ''"`
	CreatedBy   int64              `xorm:"NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

func (v41IPAllow) TableName() string { return "slithub_ip_allow" }

func v41CreateIPAllow(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v41IPAllow))
}
