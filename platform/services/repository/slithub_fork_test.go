// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// a fork gets neither the queue branches of its base nor rows for them (contract W18-CR05a, amendment item 15)
func TestForkLeavesQueueBranches(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	base := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 10})
	sha, err := git.GetFullCommitID(t.Context(), base, git.BranchPrefix+base.DefaultBranch)
	require.NoError(t, err)
	queued, kept := "slithub-queue/pr-1/"+base.DefaultBranch, "kept"
	for _, name := range []string{queued, kept} {
		require.NoError(t, git.UpdateRef(t.Context(), base, git.BranchPrefix+name, sha))
	}
	require.NoError(t, db.Insert(t.Context(), &mergequeue_model.Entry{
		RepoID: base.ID, BaseBranch: base.DefaultBranch, PullID: 1, QueueBranch: queued, State: mergequeue_model.StateQueued,
	}))

	fork, err := ForkRepository(t.Context(), user2, user2, ForkRepoOptions{BaseRepo: base, Name: "queuefork"})
	require.NoError(t, err)
	defer func() { require.NoError(t, DeleteRepositoryDirectly(t.Context(), fork.ID)) }()

	_, err = git.GetFullCommitID(t.Context(), fork, git.BranchPrefix+queued)
	assert.Error(t, err)
	unittest.AssertNotExistsBean(t, &git_model.Branch{RepoID: fork.ID, Name: queued})
	unittest.AssertExistsAndLoadBean(t, &git_model.Branch{RepoID: fork.ID, Name: kept})
}
