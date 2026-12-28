// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull // slithub: BR-CR-04-020

import (
	"strings"
	"testing"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPRContentChanged(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadBaseRepo(t.Context()))
	require.NoError(t, pr.LoadHeadRepo(t.Context()))
	require.NoError(t, pr.LoadIssue(t.Context()))
	gitRepo, closer, err := git.RepositoryFromContextOrOpen(t.Context(), pr.BaseRepo)
	require.NoError(t, err)
	defer closer.Close()
	head, err := gitRepo.GetRefCommitID(t.Context(), pr.GetGitHeadRefName())
	require.NoError(t, err)
	mb, err := git.MergeBase(t.Context(), pr.BaseRepo, pr.BaseBranch, head)
	require.NoError(t, err)

	check := func(t *testing.T) {
		changed, got := PRContentChanged(t.Context(), pr, head, head)
		assert.False(t, changed, "same commit")
		assert.Equal(t, mb, got)
		changed, _ = PRContentChanged(t.Context(), pr, mb, head)
		assert.True(t, changed, "another diff")
		changed, _ = PRContentChanged(t.Context(), pr, strings.Repeat("1", 40), head)
		assert.True(t, changed, "unknown commit: fail closed")
	}
	t.Run("branch", check)
	pr.Flow, pr.HeadCommitID = issues_model.PullRequestFlowAGit, head
	t.Run("agit", check)
}
