// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegatedRequest is a request of member on whose behalf the service account sa acts.
func delegatedRequest(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

// grant makes uid a collaborator of the repository with mode, as rows.
func grant(t *testing.T, repoID, uid int64, mode perm.AccessMode) {
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Delete(&repo_model.Collaboration{RepoID: repoID, UserID: uid})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Delete(&access_model.Access{RepoID: repoID, UserID: uid})
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: repoID, UserID: uid, Mode: mode}))
	require.NoError(t, db.Insert(ctx, &access_model.Access{RepoID: repoID, UserID: uid, Mode: mode}))
}

func TestNewPullRequestDelegatedAssignees(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	grant(t, repo.ID, member.ID, perm.AccessModeWrite)
	require.NoError(t, repo.LoadOwner(ctx))
	open := func(ctx context.Context, head string) int {
		issue := &issues_model.Issue{RepoID: repo.ID, Repo: repo, Title: head, PosterID: member.ID, Poster: member, IsPull: true}
		require.NoError(t, NewPullRequest(ctx, &NewPullRequestOptions{
			Repo: repo, Issue: issue, AssigneeIDs: []int64{2},
			PullRequest: &issues_model.PullRequest{
				HeadRepoID: repo.ID, BaseRepoID: repo.ID, HeadRepo: repo, BaseRepo: repo,
				HeadBranch: head, BaseBranch: "master", Type: issues_model.PullRequestGitea,
			},
		}))
		n, err := db.GetEngine(t.Context()).Where("issue_id = ?", issue.ID).Count(new(issues_model.IssueAssignees))
		require.NoError(t, err)
		return int(n)
	}
	assert.Zero(t, open(delegatedRequest(t, member.ID, 5), "DefaultBranch"), "the service account only reads")
	assert.Equal(t, 1, open(ctx, "develop"))
	grant(t, repo.ID, 5, perm.AccessModeWrite)
	assert.Equal(t, 1, open(delegatedRequest(t, member.ID, 5), "branch2"), "both may")
}

func TestCheckPullMergeableDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	sa := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	grant(t, repo.ID, member.ID, perm.AccessModeAdmin)
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
	require.NoError(t, pr.LoadIssue(ctx))
	_, err := db.GetEngine(ctx).Exec("UPDATE pull_request SET status = ? WHERE id = ?", issues_model.PullRequestStatusMergeable, pr.ID)
	require.NoError(t, err)
	pr.Status = issues_model.PullRequestStatusMergeable
	rule := &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: pr.BaseBranch, EnableMergeWhitelist: true}
	require.NoError(t, git_model.UpdateProtectBranch(ctx, repo, rule, git_model.WhitelistOptions{}))
	set := func(listed []int64, approvals int64) {
		rule.MergeWhitelistUserIDs, rule.RequiredApprovals = listed, approvals
		_, err := db.GetEngine(t.Context()).ID(rule.ID).Cols("merge_whitelist_user_i_ds", "required_approvals").Update(rule)
		require.NoError(t, err)
	}
	merge := func(force bool) error {
		ctx := delegatedRequest(t, member.ID, sa.ID)
		p, err := access_model.GetDoerRepoPermission(ctx, repo, member)
		require.NoError(t, err)
		pr.BaseRepo = nil
		return CheckPullMergeable(ctx, member, &p, pr, MergeCheckTypeGeneral, repo_model.MergeStyleMerge, force)
	}
	set([]int64{member.ID}, 0)
	p, err := access_model.GetDoerRepoPermission(ctx, repo, member)
	require.NoError(t, err)
	assert.NoError(t, CheckPullMergeable(ctx, member, &p, pr, MergeCheckTypeGeneral, repo_model.MergeStyleMerge, false), "without delegation")
	assert.ErrorIs(t, merge(false), ErrNoPermissionToMerge)
	grant(t, repo.ID, sa.ID, perm.AccessModeWrite)
	set([]int64{member.ID, sa.ID}, 1)
	assert.ErrorIs(t, merge(true), ErrNotReadyToMerge)
	grant(t, repo.ID, sa.ID, perm.AccessModeAdmin)
	assert.NoError(t, merge(true))
}
