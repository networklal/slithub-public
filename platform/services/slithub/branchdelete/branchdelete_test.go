// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchdelete

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var nextIndex int64 = 9000

// addPull inserts an issue and its pull request row.
func addPull(t *testing.T, headRepo, baseRepo int64, head, base string, closed, merged bool, flow issues_model.PullRequestFlow) {
	t.Helper()
	nextIndex++
	issue := &issues_model.Issue{RepoID: baseRepo, Index: nextIndex, PosterID: 1, Title: "t", IsPull: true, IsClosed: closed}
	_, err := db.GetEngine(t.Context()).NoAutoTime().Insert(issue)
	require.NoError(t, err)
	pr := &issues_model.PullRequest{IssueID: issue.ID, Index: nextIndex, HeadRepoID: headRepo, BaseRepoID: baseRepo, HeadBranch: head, BaseBranch: base, HasMerged: merged, Flow: flow}
	_, err = db.GetEngine(t.Context()).Insert(pr)
	require.NoError(t, err)
}

func TestOpenPulls(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const repo, other = int64(1), int64(2)
	gh, agit := issues_model.PullRequestFlowGithub, issues_model.PullRequestFlowAGit

	addPull(t, repo, repo, "bt-feat", "bt-main", false, false, gh) // open from bt-feat
	addPull(t, repo, repo, "bt-feat", "bt-dev", false, false, gh)  // open from bt-feat, other base
	addPull(t, repo, repo, "bt-sub", "bt-feat", false, false, gh)  // open into bt-feat
	addPull(t, repo, repo, "bt-feat", "bt-main", true, false, gh)  // closed: not counted
	addPull(t, repo, repo, "bt-feat", "bt-main", false, true, gh)  // merged: not counted
	addPull(t, repo, repo, "bt-agit", "bt-main", false, false, agit)
	addPull(t, repo, repo, "bt-main", "bt-agit", false, false, agit) // AGit into bt-agit: counted as base
	addPull(t, other, repo, "bt-feat", "bt-main", false, false, gh)  // another repository's branch of the same name
	addPull(t, repo, other, "bt-up", "bt-main", false, false, gh)    // from bt-up into another repository: counted as head

	got, err := OpenPulls(t.Context(), repo, []string{"bt-feat", "bt-agit", "bt-up", "bt-quiet", "bt-sub"})
	require.NoError(t, err)
	assert.Equal(t, map[string]Open{
		"bt-feat": {Head: 2, Base: 1},
		"bt-agit": {Head: 0, Base: 1},
		"bt-up":   {Head: 1, Base: 0},
		"bt-sub":  {Head: 1, Base: 0},
	}, got)
	_, quiet := got["bt-quiet"]
	assert.False(t, quiet, "a name with no open pull request is absent")

	none, err := OpenPulls(t.Context(), repo, nil)
	require.NoError(t, err)
	assert.Empty(t, none)
}
