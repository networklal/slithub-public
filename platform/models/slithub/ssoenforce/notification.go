// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"

	"gitea.dev/models/db"

	"xorm.io/builder"
)

// NotificationOwnerIDsWhere answers the distinct repository owner IDs of the notifications matching cond
// (contract X17 4.4).
func NotificationOwnerIDsWhere(ctx context.Context, cond builder.Cond) ([]int64, error) {
	ids := make([]int64, 0, 4)
	err := db.GetEngine(ctx).Table("notification").Distinct("repository.owner_id").
		Join("INNER", "repository", "repository.id = notification.repo_id").
		Where(cond).
		Find(&ids)
	return ids, err
}

// OfOwners is the condition that keeps only the notifications of repositories owned by one of owners, read when the
// query runs; an empty list matches nothing (contract X17 4.4, SEC-S33a).
func OfOwners(owners []int64) builder.Cond {
	return builder.In("notification.repo_id", builder.Select("id").From("repository").Where(builder.In("owner_id", owners)))
}
