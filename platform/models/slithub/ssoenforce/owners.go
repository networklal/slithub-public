// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"

	"gitea.dev/models/db"

	"xorm.io/builder"
)

// ownerQueryChunk is the most IDs one owner read binds (A-50: below the SQLite and PostgreSQL bind limits);
// a variable so a test can lower it.
var ownerQueryChunk = 1000

// onOwnerChunk, when set by a test, sees the IDs of each owner read.
var onOwnerChunk func(ids []int64)

// RepoOwners answers the owner ID of each repository in ids (a repository that does not exist is absent).
func RepoOwners(ctx context.Context, ids []int64) (map[int64]int64, error) {
	owners := make(map[int64]int64, len(ids))
	for start := 0; start < len(ids); start += ownerQueryChunk {
		chunk := ids[start:min(start+ownerQueryChunk, len(ids))]
		if onOwnerChunk != nil {
			onOwnerChunk(chunk)
		}
		var rows []struct {
			ID      int64 `xorm:"id"`
			OwnerID int64 `xorm:"owner_id"`
		}
		if err := db.GetEngine(ctx).Table("repository").Cols("id", "owner_id").Where(builder.In("id", chunk)).Find(&rows); err != nil {
			return nil, err
		}
		for _, r := range rows {
			owners[r.ID] = r.OwnerID
		}
	}
	return owners, nil
}
