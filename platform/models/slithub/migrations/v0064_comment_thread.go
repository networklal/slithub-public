// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"context"

	"gitea.dev/models/db"
)

// Frozen copy of models/slithub/conversation.CommentThread (contract W18-COLLAB02 D5).
type v64CommentThread struct {
	ID           int64 `xorm:"pk autoincr"`
	CommentID    int64 `xorm:"UNIQUE NOT NULL"`
	RootID       int64 `xorm:"INDEX NOT NULL"`
	IssueID      int64 `xorm:"INDEX NOT NULL"`
	RepoID       int64 `xorm:"INDEX NOT NULL"`
	ResolvedBy   int64 `xorm:"NOT NULL DEFAULT 0"`
	ResolvedUnix int64 `xorm:"NOT NULL DEFAULT 0"`
	CreatedUnix  int64 `xorm:"created"`
}

func (v64CommentThread) TableName() string { return "slithub_comment_thread" }

func v64CreateCommentThread(_ context.Context, x db.EngineMigration) error {
	return x.Sync(new(v64CommentThread))
}
