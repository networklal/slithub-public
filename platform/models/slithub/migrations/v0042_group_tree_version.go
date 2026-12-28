// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/group.TreeVersion (contract X17c section 3, December 17 amendment).
type v42GroupTreeVersion struct {
	ID      int64 `xorm:"pk"`
	Version int64 `xorm:"NOT NULL DEFAULT 0"`
}

func (v42GroupTreeVersion) TableName() string { return "slithub_group_tree_version" }

// Seeds row 1 only when it is missing, so a rerun keeps a changed counter.
func v42CreateGroupTreeVersion(_ context.Context, x db.EngineMigration) error {
	if err := x.Sync(new(v42GroupTreeVersion)); err != nil {
		return err
	}
	has, err := x.Get(&v42GroupTreeVersion{ID: 1})
	if err != nil || has {
		return err
	}
	_, err = x.Insert(&v42GroupTreeVersion{ID: 1, Version: 0})
	return err
}
