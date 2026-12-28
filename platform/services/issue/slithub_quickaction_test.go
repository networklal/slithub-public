// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issue // slithub: BR-CR-01-011

import (
	"testing"

	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCreateIssueCommentAssignQuickAction(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	pull := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	unittest.AssertNotExistsBean(t, &issues_model.IssueAssignees{IssueID: pull.ID, AssigneeID: owner.ID})

	comment, err := CreateIssueComment(t.Context(), owner, repo, pull, "/assign @user3 @"+owner.Name, nil)
	require.NoError(t, err)
	assert.NotZero(t, comment.ID)
	unittest.AssertExistsAndLoadBean(t, &issues_model.IssueAssignees{IssueID: pull.ID, AssigneeID: owner.ID})
	unittest.AssertNotExistsBean(t, &issues_model.IssueAssignees{IssueID: pull.ID, AssigneeID: 3})
}
