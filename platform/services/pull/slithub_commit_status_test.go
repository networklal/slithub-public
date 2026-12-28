// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	checksource_model "gitea.dev/models/slithub/checksource"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/commitstatus"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// a required context reported only by a source the rule refuses is not success
func TestSlithubCommitStatusOf(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const sha = "2222222222222222222222222222222222222222"
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	rule := &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: "main", EnableStatusCheck: true, StatusCheckContexts: []string{"ci/build"}}
	require.NoError(t, db.Insert(t.Context(), rule))
	require.NoError(t, db.Insert(t.Context(), &git_model.CommitStatus{
		RepoID: repo.ID, SHA: sha, Index: 1, Context: "ci/build", CreatorID: 2,
		ContextHash: git_model.HashCommitStatusContext("ci/build"), State: commitstatus.CommitStatusSuccess,
	}))

	res, err := SlithubCommitStatusOf(t.Context(), repo, "main", sha)
	require.NoError(t, err)
	assert.Equal(t, commitstatus.CommitStatusSuccess, res.State)
	assert.Equal(t, []string{"ci/build"}, res.Required)

	require.NoError(t, db.Insert(t.Context(), &checksource_model.Source{RepoID: repo.ID, RuleID: rule.ID, Context: "ci/build", SourceUserID: 4}))
	res, err = SlithubCommitStatusOf(t.Context(), repo, "main", sha)
	require.NoError(t, err)
	assert.NotEqual(t, commitstatus.CommitStatusSuccess, res.State)
}
