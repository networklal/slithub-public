// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergequeue

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestQueueBranchName(t *testing.T) {
	for name, want := range map[string]bool{
		"slithub-queue": true, "slithub-queue/pr-1/main": true, "slithub-queuex/a": false, "main": false, "a/slithub-queue/b": false,
	} {
		assert.Equal(t, want, IsQueueBranch(name), name)
		assert.Equal(t, want, IsQueueRef(git.RefNameFromBranch(name)), name)
	}
	assert.False(t, IsQueueRef("refs/tags/slithub-queue/a"))
}

func TestQueueRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, InsertBranch(ctx, &Branch{RepoID: 1, BranchName: "main"}))
	require.Error(t, InsertBranch(ctx, &Branch{RepoID: 1, BranchName: "main"}))
	require.NoError(t, InsertBranch(ctx, &Branch{RepoID: 2, BranchName: "main"}))

	has, err := HasQueue(ctx, 1)
	require.NoError(t, err)
	assert.True(t, has)
	on, err := IsQueueBranchEnabled(ctx, 1, "Main")
	require.NoError(t, err)
	assert.False(t, on)

	other, err := Branches(ctx, 2)
	require.NoError(t, err)
	require.Len(t, other, 1)
	_, err = GetBranchByRepoAndID(ctx, 1, other[0].ID)
	assert.ErrorIs(t, err, util.ErrNotExist)

	e := &Entry{RepoID: 1, BaseBranch: "main", PullID: 3, Position: 1, DoerID: 2, State: StateQueued}
	require.NoError(t, db.Insert(ctx, e))
	sha, err := StatusCommitFor(ctx, 3)
	require.NoError(t, err)
	assert.Empty(t, sha)
	e.QueueBranch, e.QueueCommitID = "slithub-queue/pr-1/main", "abc"
	ok, err := UpdateLive(ctx, e, "queue_branch", "queue_commit_id")
	require.NoError(t, err)
	assert.True(t, ok)
	names, err := BranchNames(ctx, 1)
	require.NoError(t, err)
	assert.Equal(t, []string{"slithub-queue/pr-1/main"}, names)

	require.NoError(t, db.GetEngine(ctx).Sync(new(branchRow))) // models/git owns the table and imports this package
	require.NoError(t, db.Insert(ctx, &branchRow{RepoID: 1, Name: e.QueueBranch}))
	require.NoError(t, PurgeBranchRow(ctx, 1, e.QueueBranch))
	n, err := db.GetEngine(ctx).Table("branch").Where("repo_id = 1 AND name = ?", e.QueueBranch).Count()
	require.NoError(t, err)
	assert.Zero(t, n)

	ok, err = EndSkipped(ctx, e.ID, "x")
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = UpdateLive(ctx, e, "state")
	require.NoError(t, err)
	assert.False(t, ok, "an ended entry is not written again")
	live, err := LiveEntryByPull(ctx, 3)
	require.NoError(t, err)
	assert.Nil(t, live)

	require.NoError(t, DeleteRepoRows(ctx, 1))
	unittest.AssertNotExistsBean(t, &Entry{RepoID: 1})
	unittest.AssertNotExistsBean(t, &Branch{RepoID: 1})
	unittest.AssertExistsAndLoadBean(t, &Branch{RepoID: 2})
}

type branchRow struct {
	RepoID int64
	Name   string
}

func (branchRow) TableName() string { return "branch" }
