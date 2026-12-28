// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery // slithub: BR-SEARCH-01-036

import (
	"slices"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Change request 2 of repository 1 (issue 3, open): an approval rule of master asks for two of the users 2 (writer),
// 4 (writer) and 5 (reader); the branch rule asks for none.
func TestReviewDecisionRules(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	// kept approvals, so that the fixture heads need no Git comparison
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyApprovalsKeepOnPush, Value: true}})
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("repo_id = 1").Delete(new(git_model.ProtectedBranch))
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("repo_id = 1 AND user_id IN (4, 5)").Delete(new(access_model.Access))
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &access_model.Access{UserID: 4, RepoID: 1, Mode: perm_model.AccessModeWrite}))
	pb := &git_model.ProtectedBranch{RepoID: 1, RuleName: "master"}
	require.NoError(t, db.Insert(ctx, pb))
	require.NoError(t, mergerule_model.InsertRule(ctx, &mergerule_model.Rule{RepoID: 1, Name: "two", RequiredApprovals: 2}, []int64{2, 4, 5}, nil))

	reviews := func(rows ...*issues_model.Review) {
		_, err := db.GetEngine(ctx).Where("issue_id = 3").Delete(new(issues_model.Review))
		require.NoError(t, err)
		for _, r := range rows {
			r.IssueID = 3
			require.NoError(t, db.Insert(ctx, r))
		}
	}
	approve := func(user int64, official bool) *issues_model.Review {
		return &issues_model.Review{Type: issues_model.ReviewTypeApprove, ReviewerID: user, Official: official}
	}
	check := func(name string, want ...string) {
		t.Helper()
		var got []string
		for _, word := range []string{"approved", "required", "changes_requested", "none"} {
			if slices.Contains(matched(t, nil, view(Pulls), "review:"+word), 3) {
				got = append(got, word)
			}
		}
		assert.Equal(t, want, got, name)
	}

	reviews()
	check("no review", "required", "none")
	reviews(approve(2, true))
	check("one of two", "required")
	reviews(approve(2, true), approve(4, true))
	check("both", "approved")
	reviews(approve(5, false))
	check("approver without write access", "required")
	reviews(&issues_model.Review{Type: issues_model.ReviewTypeReject, ReviewerID: 5})
	check("his rejection", "changes_requested")

	reviews(approve(2, true), approve(4, true))
	_, err = db.GetEngine(ctx).ID(1).Cols("is_private").NoAutoTime().Update(&repo_model.Repository{IsPrivate: true})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Where("repo_id = 1 AND user_id = 4").Delete(new(access_model.Access))
	require.NoError(t, err)
	check("one approver removed", "required")
	_, err = db.GetEngine(ctx).ID(1).Cols("is_private").NoAutoTime().Update(&repo_model.Repository{})
	require.NoError(t, err)

	reviews(approve(5, false))
	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: 1, RuleName: "other"}))
	_, err = db.GetEngine(ctx).ID(pb.ID).Delete(new(git_model.ProtectedBranch))
	require.NoError(t, err)
	check("unprotected base: the rules do not apply", "none")

	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: 1, RuleName: "master"}))
	reviews(approve(2, true))
	_, err = db.GetEngine(ctx).ID(3).Cols("is_closed").NoAutoTime().Update(&issues_model.Issue{IsClosed: true})
	require.NoError(t, err)
	check("closed: the stored decision", "approved")
}
