// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package invite

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_environment_model "gitea.dev/models/slithub/environment"
	slithub_ipallow_model "gitea.dev/models/slithub/ipallow"
	slithub_mergerule_model "gitea.dev/models/slithub/mergerule"
	slithub_placeholder_model "gitea.dev/models/slithub/placeholder"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRunDueSweepsSideRows: rows whose organisation, repository, team, run or issue is gone go; the others stay
// (contract W19-CLEAN part C).
func TestRunDueSweepsSideRows(t *testing.T) {
	prepare(t)
	const gone = int64(999999)
	var runID int64
	has, err := db.GetEngine(t.Context()).Table("action_run").Cols("id").Get(&runID)
	require.NoError(t, err)
	require.True(t, has)
	invalid := &slithub_mergerule_model.Rule{RepoID: 3, Name: "gone-team", RequiredApprovals: 1}
	require.NoError(t, slithub_mergerule_model.InsertRule(t.Context(), invalid, nil, []int64{gone}))
	living := &slithub_mergerule_model.Rule{RepoID: 1, Name: "living", RequiredApprovals: 1}
	require.NoError(t, slithub_mergerule_model.InsertRule(t.Context(), living, []int64{2}, []int64{2}))
	for _, bean := range []any{
		&slithub_ipallow_model.Entry{OwnerID: gone, CIDR: "192.0.2.0/24", CreatedBy: 1},
		&slithub_ipallow_model.Entry{OwnerID: 3, CIDR: "192.0.2.0/24", CreatedBy: 1},
		&slithub_ipallow_model.Entry{OwnerID: 0, CIDR: "192.0.2.0/24", CreatedBy: 1},
		&slithub_placeholder_model.Membership{PlaceholderID: 1, RepoID: gone, AccessMode: 1},
		&slithub_placeholder_model.Membership{PlaceholderID: 1, RepoID: 3, AccessMode: 1},
		&slithub_environment_model.Review{RunID: gone, RunAttemptID: 1, EnvironmentID: 1, UserID: 2, State: "approved", Comment: "c"},
		&slithub_environment_model.Review{RunID: runID, RunAttemptID: 1, EnvironmentID: 1, UserID: 2, State: "approved", Comment: "c"},
		&issues_model.Review{IssueID: gone, ReviewerID: 2, Content: "w19"},
		&issues_model.Review{IssueID: 1, ReviewerID: 2, Content: "w19"},
	} {
		require.NoError(t, db.Insert(t.Context(), bean))
	}
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	pr := &issues_model.PullRequest{IssueID: 99999, BaseRepoID: 3, BaseRepo: repo, BaseBranch: "master",
		Issue: &issues_model.Issue{ID: 99999, PosterID: 4, CreatedUnix: timeutil.TimeStampNow()}}
	blocks := func() {
		res, err := slithub_mergerule_model.Evaluate(t.Context(), &git_model.ProtectedBranch{}, pr)
		require.NoError(t, err)
		require.Len(t, res.Rules, 1)
		assert.True(t, res.Rules[0].Invalid)
		assert.False(t, res.Rules[0].Met)
	}
	count := func(table, cond string, args ...any) int64 {
		n, err := db.GetEngine(t.Context()).Table(table).Where(cond, args...).Count()
		require.NoError(t, err)
		return n
	}

	blocks()
	require.NoError(t, RunDue(t.Context(), usr(t, 1)))
	blocks()
	assert.Zero(t, count("slithub_ip_allow", "owner_id = ?", gone))
	assert.EqualValues(t, 2, count("slithub_ip_allow", "owner_id IN (0, 3)"))
	assert.Zero(t, count("slithub_placeholder_membership", "repo_id = ?", gone))
	assert.EqualValues(t, 1, count("slithub_placeholder_membership", "repo_id = ?", 3))
	assert.Zero(t, count("slithub_approval_rule_approver", "team_id = ?", gone))
	assert.EqualValues(t, 1, count("slithub_approval_rule_approver", "rule_id = ? AND team_id = ?", living.ID, 2))
	assert.EqualValues(t, 1, count("slithub_approval_rule_approver", "rule_id = ? AND user_id = ?", living.ID, 2))
	assert.Zero(t, count("slithub_deployment_review", "run_id = ?", gone))
	assert.EqualValues(t, 1, count("slithub_deployment_review", "run_id = ?", runID))
	assert.Zero(t, count("review", "issue_id = ?", gone))
	assert.EqualValues(t, 1, count("review", "issue_id = 1 AND content = 'w19'"))
}
