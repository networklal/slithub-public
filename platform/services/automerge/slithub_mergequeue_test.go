// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package automerge // slithub: BR-CR-05-017

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	pull_model "gitea.dev/models/pull"
	repo_model "gitea.dev/models/repo"
	mergequeue_model "gitea.dev/models/slithub/mergequeue"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestNoAutoMergeIntoAQueueBranch(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	pr.Status = issues_model.PullRequestStatusMergeable
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, pull_model.ScheduleAutoMerge(t.Context(), doer, pr.ID, repo_model.MergeStyleMerge, "", false))
	require.NoError(t, db.Insert(t.Context(), &mergequeue_model.Branch{RepoID: pr.BaseRepoID, BranchName: pr.BaseBranch}))

	err := handlePullRequestAutoMerge(t.Context(), pr, "")
	require.ErrorIs(t, err, errSkipAutoMerge)
	assert.ErrorContains(t, err, "merge queue")
}
