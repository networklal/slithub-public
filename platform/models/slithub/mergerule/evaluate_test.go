// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule_test

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/mergerule"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const issueID = 99999

var keep = registry.Value{ScopeKind: registry.ScopeRepo, ScopeID: 3, Key: registry.KeyApprovalsKeepOnPush, Value: true}

// repo3 of org3: team 2 (write) holds it, with members 2 and 4; team 7 does not hold it, with member 15.
func change(t *testing.T) *issues_model.PullRequest {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{keep}) // kept approvals: no commit is compared (BR-CR-04-020 "unless the project chooses to keep them")
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	return &issues_model.PullRequest{
		IssueID: issueID, BaseRepoID: 3, BaseRepo: repo, BaseBranch: "master",
		Issue: &issues_model.Issue{ID: issueID, PosterID: 4, CreatedUnix: timeutil.TimeStampNow()},
	}
}

func review(t *testing.T, r issues_model.Review) {
	r.IssueID = issueID
	require.NoError(t, db.Insert(t.Context(), &r))
}

func evaluate(t *testing.T, pb *git_model.ProtectedBranch, pr *issues_model.PullRequest) *mergerule.Result {
	res, err := mergerule.Evaluate(t.Context(), pb, pr)
	require.NoError(t, err)
	return res
}

func TestApplicable(t *testing.T) {
	pr := change(t)
	insert(t, 3, "all", 0, []int64{2}, nil)
	insert(t, 3, "release", 0, []int64{2}, nil, "release/*")
	insert(t, 3, "main", 0, []int64{2}, nil, "main")
	names := func(pb *git_model.ProtectedBranch, branch string) (res []string) {
		pr.BaseBranch = branch
		rules, err := mergerule.Applicable(t.Context(), pb, pr)
		require.NoError(t, err)
		for _, r := range rules {
			res = append(res, r.Name)
		}
		return res
	}
	pb := &git_model.ProtectedBranch{}
	assert.Empty(t, names(nil, "main"))
	assert.Equal(t, []string{"all", "main"}, names(pb, "main"))
	assert.Equal(t, []string{"all", "release"}, names(pb, "release/1"))
	assert.Equal(t, []string{"all"}, names(pb, "dev"))
}

func TestEvaluate(t *testing.T) {
	pb := &git_model.ProtectedBranch{}
	state := func(t *testing.T, pr *issues_model.PullRequest) mergerule.RuleState {
		res := evaluate(t, pb, pr)
		require.Len(t, res.Rules, 1)
		return res.Rules[0]
	}

	t.Run("direct members of holding teams only", func(t *testing.T) {
		pr := change(t)
		insert(t, 3, "a", 3, []int64{5}, []int64{2, 7}) // 5 cannot read the private repository, 15 is in a team without it
		for _, id := range []int64{5, 15, 2} {
			review(t, issues_model.Review{ReviewerID: id, Type: issues_model.ReviewTypeApprove})
		}
		s := state(t, pr)
		assert.Equal(t, 1, s.Approvals)
		assert.Equal(t, 2, s.Eligible)
		assert.True(t, s.Invalid)
		assert.False(t, s.Met)
	})
	t.Run("blocked account", func(t *testing.T) {
		pr := change(t)
		insert(t, 3, "a", 1, []int64{2}, nil)
		review(t, issues_model.Review{ReviewerID: 2, Type: issues_model.ReviewTypeApprove})
		_, err := db.GetEngine(t.Context()).ID(2).Cols("prohibit_login").Update(&user_model.User{ProhibitLogin: true})
		require.NoError(t, err)
		s := state(t, pr)
		assert.Zero(t, s.Approvals)
		assert.Zero(t, s.Eligible)
		assert.True(t, s.Invalid)
	})
	t.Run("approver of the second team", func(t *testing.T) {
		pr := change(t)
		insert(t, 3, "a", 1, nil, []int64{7, 2})
		review(t, issues_model.Review{ReviewerID: 4, Type: issues_model.ReviewTypeApprove})
		pr.Issue.PosterID = 2
		assert.True(t, state(t, pr).Met)
	})
	for name, reviews := range map[string][]issues_model.Review{
		"reject after approve":           {{Type: issues_model.ReviewTypeApprove}, {Type: issues_model.ReviewTypeReject}},
		"dismissed":                      {{Type: issues_model.ReviewTypeApprove, Dismissed: true}},
		"older approve below dismissed":  {{Type: issues_model.ReviewTypeApprove}, {Type: issues_model.ReviewTypeReject, Dismissed: true}},
		"imported for an unknown author": {{Type: issues_model.ReviewTypeApprove, OriginalAuthorID: 7}},
		"review requested again":         {{Type: issues_model.ReviewTypeApprove}, {Type: issues_model.ReviewTypeRequest}},
	} {
		t.Run(name, func(t *testing.T) {
			pr := change(t)
			insert(t, 3, "a", 1, []int64{2}, nil)
			for _, r := range reviews {
				r.ReviewerID = 2
				review(t, r)
			}
			s := state(t, pr)
			assert.Zero(t, s.Approvals)
			assert.False(t, s.Met)
		})
	}
	t.Run("stale", func(t *testing.T) {
		pr := change(t)
		insert(t, 3, "a", 1, []int64{2}, nil)
		review(t, issues_model.Review{ReviewerID: 2, Type: issues_model.ReviewTypeApprove, Stale: true})
		assert.True(t, state(t, pr).Met, "kept approvals count")
		res := evaluate(t, &git_model.ProtectedBranch{IgnoreStaleApprovals: true}, pr)
		assert.False(t, res.Met())
	})
	t.Run("author, optional, changed", func(t *testing.T) {
		pr := change(t)
		insert(t, 3, "a", 1, []int64{4}, nil)
		review(t, issues_model.Review{ReviewerID: 4, Type: issues_model.ReviewTypeApprove})
		assert.False(t, state(t, pr).Met, "the author may not approve by default")
		registry.Replace([]registry.Value{keep, {ScopeKind: registry.ScopeRepo, ScopeID: 3, Key: registry.KeyApprovalsPreventAuthor, Value: false}})
		assert.True(t, state(t, pr).Met)
		assert.False(t, state(t, pr).Changed)
		pr.Issue.CreatedUnix = 1
		assert.True(t, state(t, pr).Changed)
	})
	t.Run("optional", func(t *testing.T) {
		pr := change(t)
		insert(t, 3, "a", 0, []int64{2}, nil)
		s := state(t, pr)
		assert.True(t, s.Optional)
		assert.True(t, s.Met)
	})
	t.Run("changes requested", func(t *testing.T) {
		pr := change(t)
		rule := insert(t, 3, "a", 0, []int64{2}, nil)
		review(t, issues_model.Review{ReviewerID: 2, Type: issues_model.ReviewTypeReject}) // eligible, unofficial
		review(t, issues_model.Review{ReviewerID: 5, Type: issues_model.ReviewTypeReject}) // in no rule
		review(t, issues_model.Review{ReviewerID: 1, Type: issues_model.ReviewTypeReject, Official: true})
		assert.Empty(t, evaluate(t, pb, pr).ChangesRequested, "an optional rule requires no review")
		rule.RequiredApprovals = 1
		require.NoError(t, mergerule.UpdateRule(t.Context(), rule, []int64{2}, nil))
		assert.Equal(t, []int64{1, 2}, evaluate(t, pb, pr).ChangesRequested)
		review(t, issues_model.Review{ReviewerID: 2, Type: issues_model.ReviewTypeApprove})
		review(t, issues_model.Review{ReviewerID: 1, Type: issues_model.ReviewTypeReject, Official: true, Dismissed: true})
		assert.Empty(t, evaluate(t, pb, pr).ChangesRequested, "superseded and dismissed")
	})
	t.Run("loaded by ID as the pre-receive hook does", func(t *testing.T) {
		require.NoError(t, unittest.PrepareTestDatabase())
		insert(t, 1, "a", 1, []int64{2}, nil)
		pr, err := issues_model.GetPullRequestByID(t.Context(), 2)
		require.NoError(t, err)
		require.Nil(t, pr.Issue)
		assert.False(t, evaluate(t, pb, pr).Met())
	})
}
