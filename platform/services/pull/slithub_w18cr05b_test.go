// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull

import (
	"testing"

	issues_model "gitea.dev/models/issues"
	pull_model "gitea.dev/models/pull"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The auto-merge worker read the schedule, then a retarget deleted it: Merge refuses and nothing is merged.
func TestMergeRefusesACancelledSchedule(t *testing.T) {
	unittest.PrepareTestEnv(t)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	require.NoError(t, pull_model.ScheduleAutoMerge(t.Context(), doer, 2, repo_model.MergeStyleMerge, "m", false))
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadIssue(t.Context()))
	require.NoError(t, pr.Issue.LoadRepo(t.Context()))
	require.NoError(t, ChangeTargetBranch(t.Context(), pr, doer, "DefaultBranch"))
	err := Merge(t.Context(), 2, doer, repo_model.MergeStyleMerge, "", "m", true)
	require.ErrorContains(t, err, "auto-merge is no longer scheduled")
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2}).HasMerged)
}
