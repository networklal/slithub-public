// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV64CreateCommentThread(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v64CreateCommentThread(t.Context(), x))
	require.NoError(t, v64CreateCommentThread(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_comment_thread")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v64CommentThread{CommentID: 1, RootID: 1, IssueID: 1, RepoID: 1})
	require.NoError(t, err)
	_, err = x.Insert(&v64CommentThread{CommentID: 1, RootID: 1, IssueID: 1, RepoID: 1})
	assert.Error(t, err, "unique comment_id")
}
