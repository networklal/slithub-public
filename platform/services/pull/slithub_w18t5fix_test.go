// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull

import (
	"testing"

	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewPullRequestAssigneesNeedWrite: user 13 has no grant on repository 10, user 12 owns it (BR-CR-01-011).
func TestNewPullRequestAssigneesNeedWrite(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	base := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 10})
	head := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 11})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: base.OwnerID})
	author := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: head.OwnerID})

	for _, c := range []struct {
		poster *user_model.User
		want   []int64
	}{{author, nil}, {owner, []int64{owner.ID}}} {
		issue := &issues_model.Issue{RepoID: base.ID, Title: "assignees", PosterID: c.poster.ID, Poster: c.poster, IsPull: true}
		require.NoError(t, NewPullRequest(t.Context(), &NewPullRequestOptions{
			Repo:  base,
			Issue: issue,
			PullRequest: &issues_model.PullRequest{
				HeadRepoID: head.ID, BaseRepoID: base.ID, HeadRepo: head, BaseRepo: base,
				HeadBranch: "master", BaseBranch: "master", Type: issues_model.PullRequestGitea,
			},
			AssigneeIDs: []int64{owner.ID},
		}))
		ids, err := issues_model.GetAssigneeIDsByIssue(t.Context(), issue.ID)
		require.NoError(t, err)
		assert.ElementsMatch(t, c.want, ids, "poster %d", c.poster.ID)
	}
}
