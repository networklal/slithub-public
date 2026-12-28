// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull // slithub: BR-CR-07-001

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/require"
)

// The move after a branch deletion is not a proposal: it takes a refs/for request onto a protected default // slithub: BR-CR-07-001
// branch also for a pusher whose key is lost in the push queue. // slithub: BR-CR-07-001
func TestRetargetAfterBranchDeletionKeepsAGitRequest(t *testing.T) { // slithub: BR-CR-07-001
	require.NoError(t, unittest.PrepareTestDatabase())                                                    // slithub: BR-CR-07-001
	require.NoError(t, db.Insert(t.Context(), &git_model.ProtectedBranch{RepoID: 1, RuleName: "master"})) // slithub: BR-CR-07-001
	_, err := db.GetEngine(t.Context()).ID(2).Cols("head_branch", "base_branch", "flow").                 // slithub: BR-CR-07-001
														Update(&issues_model.PullRequest{HeadBranch: "user4/mine", BaseBranch: "gone", Flow: issues_model.PullRequestFlowAGit}) // slithub: BR-CR-07-001
	require.NoError(t, err) // slithub: BR-CR-07-001

	require.NoError(t, retargetBranchPulls(t.Context(), user_model.NewDeployKeyUser(), 1, "gone", "master")) // slithub: BR-CR-07-001
	unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2, BaseBranch: "master"})              // slithub: BR-CR-07-001
} // slithub: BR-CR-07-001
