// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package changerequest // slithub: BR-CR-04-020

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/gittest"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	pull_service "gitea.dev/services/pull"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// laggingHead gives change request 3 of repository 1 an approval on its head ref and then moves the branch alone: the
// push happened, the push job did not run. It returns the repository, the base commit and the approved head.
func laggingHead(t *testing.T) (repo *gittest.Repo, master, approved string) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { unittest.PrepareTestEnv(t) })
	registry.Replace(nil)
	t.Cleanup(test.MockVariableValue(&pull_service.AddPullRequestToCheckQueue, func(int64) {}))
	ctx := t.Context()
	repo = gittest.Open(t, "user2/repo1.git")
	master = repo.Commit(repo.ID("refs/heads/master"), map[string]string{"a.txt": "one"})
	repo.Set(master, "refs/heads/master")
	approved = repo.Commit(master, map[string]string{"c.txt": "new"})
	repo.Set(approved, "refs/heads/branch2", "refs/pull/3/head")
	_, err := db.GetEngine(ctx).ID(2).Cols("merge_base", "status").Update(&issues_model.PullRequest{MergeBase: master, Status: issues_model.PullRequestStatusMergeable})
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: 1, RuleName: "master", RequiredApprovals: 1}))
	require.NoError(t, db.Insert(ctx, &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerID: 2, IssueID: 3, Official: true, CommitID: approved}))
	repo.Set(repo.Commit(approved, map[string]string{"c.txt": "unreviewed"}), "refs/heads/branch2")
	return repo, master, approved
}

func TestMergeLaggingHead(t *testing.T) {
	repo, master, _ := laggingHead(t)
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	base := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	perm, err := access_model.GetDoerRepoPermission(ctx, base, doer)
	require.NoError(t, err)
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	err = Merge(ctx, doer, &perm, pr, repo_model.MergeStyleMerge, "", "", "")
	assert.True(t, pull_service.IsErrSHADoesNotMatch(err), "%v", err)
	assert.Equal(t, master, repo.ID("refs/heads/master"))
}
