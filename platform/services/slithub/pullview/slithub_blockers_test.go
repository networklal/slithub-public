// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pullview // slithub: BR-CR-02-001

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeStatusBlockers(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	t.Cleanup(test.MockVariableValue(&setting.Repository.Signing.SigningKey, "none"))
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	state := func(doer *user_model.User, status issues_model.PullRequestStatus) string {
		pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2})
		pr.Status = status
		s := MergeStatus(ctx, doer, pr)
		require.NotNil(t, s)
		return s.State
	}
	const ok = issues_model.PullRequestStatusMergeable
	require.Equal(t, StateReady, state(doer, ok))
	assert.Equal(t, StateBlocked, state(doer, issues_model.PullRequestStatusAncestor))
	assert.Equal(t, StateBlocked, state(doer, issues_model.PullRequestStatusError))

	enable := func(on bool) {
		_, err := db.GetEngine(ctx).Where("repo_id = 1 AND type = ?", unit.TypeIssues).Cols("config").
			Update(&repo_model.RepoUnit{Config: &repo_model.IssuesConfig{EnableDependencies: on}})
		require.NoError(t, err)
	}
	enable(true)
	require.NoError(t, db.Insert(ctx, &issues_model.IssueDependency{UserID: 2, IssueID: 3, DependencyID: 1}))
	assert.Equal(t, StateBlocked, state(doer, ok), "open dependency")
	closed := func(value bool) {
		_, err := db.GetEngine(ctx).ID(1).Cols("is_closed").NoAutoTime().Update(&issues_model.Issue{IsClosed: value})
		require.NoError(t, err)
	}
	closed(true)
	assert.Equal(t, StateReady, state(doer, ok), "closed dependency")
	closed(false)
	enable(false)
	assert.Equal(t, StateReady, state(doer, ok), "dependencies switched off")

	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: 1, RuleName: "master", RequireSignedCommits: true}))
	assert.Equal(t, StateBlocked, state(doer, ok), "the platform cannot sign")
	assert.Equal(t, StateBlocked, state(nil, ok), "no doer")
}
