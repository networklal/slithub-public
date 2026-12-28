// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issues_test // slithub: BR-CR-04-007

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestGrantedApprovalsPeople: a person counts once, and only while they may still review (kept approvals, so no Git).
func TestGrantedApprovalsPeople(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyApprovalsKeepOnPush, Value: true}})
	ctx := t.Context()
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2}) // open, issue 3, poster 1, repository 1
	pb := &git_model.ProtectedBranch{RepoID: 1, RuleName: "master", RequiredApprovals: 1}
	_, err := db.GetEngine(ctx).Where("issue_id = 3").Delete(new(issues_model.Review))
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("repo_id = 1 AND user_id IN (4, 5)").Delete(new(access_model.Access))
	require.NoError(t, err)
	approve := func(user int64) {
		require.NoError(t, db.Insert(ctx, &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerID: user, IssueID: 3, Official: true}))
	}
	count := func() int64 {
		return issues_model.GetGrantedApprovalsCount(ctx, pb, unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: pr.ID}))
	}
	write := func(user int64) {
		require.NoError(t, db.Insert(ctx, &access_model.Access{UserID: user, RepoID: 1, Mode: perm_model.AccessModeWrite}))
	}
	account := func(col string, u *user_model.User) {
		_, err := db.GetEngine(ctx).ID(4).Cols(col).Update(u)
		require.NoError(t, err)
	}

	approve(4)
	approve(4)
	assert.Zero(t, count(), "no write access")
	write(4)
	assert.EqualValues(t, 1, count(), "two rows of one reviewer")
	account("prohibit_login", &user_model.User{ProhibitLogin: true})
	assert.Zero(t, count(), "blocked")
	account("prohibit_login", &user_model.User{})
	account("is_active", &user_model.User{IsActive: false})
	assert.Zero(t, count(), "inactive")
	account("is_active", &user_model.User{IsActive: true})
	approve(5)
	write(5)
	assert.EqualValues(t, 2, count(), "two people")

	// on the approvals list, but no longer able to read the private repository
	_, err = db.GetEngine(ctx).ID(1).Cols("is_private").NoAutoTime().Update(&repo_model.Repository{IsPrivate: true})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("repo_id = 1 AND user_id IN (4, 5)").Delete(new(access_model.Access))
	require.NoError(t, err)
	pb.EnableApprovalsWhitelist, pb.ApprovalsWhitelistUserIDs = true, []int64{4}
	assert.Zero(t, count(), "on the list without access")
}
