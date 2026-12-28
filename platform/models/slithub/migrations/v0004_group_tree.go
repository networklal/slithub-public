// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// v4GroupTree is a frozen copy of models/slithub/group.GroupTree (F5 contract section 3).
type v4GroupTree struct {
	OrgID        int64  `xorm:"pk"`
	ParentID     int64  `xorm:"NOT NULL INDEX UNIQUE(s)"`
	Segment      string `xorm:"VARCHAR(40) NOT NULL"`
	LowerSegment string `xorm:"VARCHAR(40) NOT NULL UNIQUE(s)"`
	Depth        int    `xorm:"NOT NULL"`
}

func (v4GroupTree) TableName() string { return "slithub_group_tree" }

// v4GroupPathRedirect is a frozen copy of models/slithub/group.GroupPathRedirect.
type v4GroupPathRedirect struct {
	ID           int64  `xorm:"pk autoincr"`
	LowerOldPath string `xorm:"VARCHAR(820) NOT NULL UNIQUE"`
	OrgID        int64  `xorm:"NOT NULL INDEX"`
	CreatedUnix  int64  `xorm:"NOT NULL"`
}

func (v4GroupPathRedirect) TableName() string { return "slithub_group_path_redirect" }

func v4CreateGroupTree(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v4GroupTree), new(v4GroupPathRedirect))
}
