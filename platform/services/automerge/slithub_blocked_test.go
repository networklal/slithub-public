// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package automerge // slithub: BR-CR-05-014

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	pull_model "gitea.dev/models/pull"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	slithub_automerge "gitea.dev/services/slithub/automerge"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAutoMergeBlockedAccount(t *testing.T) {
	for name, account := range map[string]*user_model.User{
		"is_active":      {IsActive: false},
		"prohibit_login": {IsActive: true, ProhibitLogin: true},
		"":               nil,
	} {
		t.Run(name, func(t *testing.T) {
			unittest.PrepareTestEnv(t)
			ctx := t.Context()
			// the target asks for an approval, so an active account keeps its schedule
			require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: 1, RuleName: "master", RequiredApprovals: 1}))
			pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
			pr.Status = issues_model.PullRequestStatusMergeable
			require.NoError(t, pr.LoadBaseRepo(ctx))
			head, err := git.GetFullCommitID(ctx, pr.BaseRepo, pr.GetGitHeadRefName())
			require.NoError(t, err)
			doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
			require.NoError(t, pull_model.ScheduleAutoMerge(ctx, doer, pr.ID, repo_model.MergeStyleMerge, "", false))
			if account != nil {
				_, err = db.GetEngine(ctx).ID(2).Cols(name).Update(account)
				require.NoError(t, err)
			}
			require.ErrorIs(t, handlePullRequestAutoMerge(ctx, pr, head), errSkipAutoMerge)
			assert.False(t, unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: pr.IssueID}).IsClosed)
			if account == nil {
				unittest.AssertExistsAndLoadBean(t, &pull_model.AutoMerge{PullID: pr.ID})
				return
			}
			unittest.AssertNotExistsBean(t, &pull_model.AutoMerge{PullID: pr.ID})
			unittest.AssertExistsAndLoadBean(t, &issues_model.Comment{IssueID: pr.IssueID, Content: slithub_automerge.ReasonBlocked})
		})
	}
}
