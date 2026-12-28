// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/reviewcomment.ReviewComment (contract W18-CR03a D1).
type v53ReviewComment struct {
	ID           int64  `xorm:"pk autoincr"`
	CommentID    int64  `xorm:"UNIQUE NOT NULL"`
	RepoID       int64  `xorm:"INDEX NOT NULL"`
	AnchorSHA    string `xorm:"VARCHAR(64) NOT NULL DEFAULT ''"`
	LineStart    uint64 `xorm:"NOT NULL DEFAULT 0"`
	RootID       int64  `xorm:"NOT NULL DEFAULT 0"`
	ResolvedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
	RejectedBy   int64  `xorm:"NOT NULL DEFAULT 0"`
	RejectedUnix int64  `xorm:"NOT NULL DEFAULT 0"`
}

func (v53ReviewComment) TableName() string { return "slithub_review_comment" }

func v53CreateReviewComment(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v53ReviewComment))
}
