// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
	"gitea.dev/modules/timeutil"
)

// v9GroupDeletion is a frozen copy of models/slithub/group.GroupDeletion (contract S11 section 3).
type v9GroupDeletion struct {
	OrgID       int64              `xorm:"pk"`
	DeletedBy   int64              `xorm:"NOT NULL INDEX"`
	DeletedUnix timeutil.TimeStamp `xorm:"NOT NULL"`
	DueUnix     timeutil.TimeStamp `xorm:"NOT NULL INDEX"`
}

func (v9GroupDeletion) TableName() string { return "slithub_group_deletion" }

// v9GroupDeletionRepo is a frozen copy of models/slithub/group.GroupDeletionRepo.
type v9GroupDeletionRepo struct {
	RepoID int64 `xorm:"pk"`
	OrgID  int64 `xorm:"NOT NULL INDEX"`
}

func (v9GroupDeletionRepo) TableName() string { return "slithub_group_deletion_repo" }

func v9CreateGroupDeletion(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v9GroupDeletion), new(v9GroupDeletionRepo))
}
