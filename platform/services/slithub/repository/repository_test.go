// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetReadable(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	repo, err := GetReadable(t.Context(), user2, false, "user2", "repo2")
	require.NoError(t, err)
	require.NotNil(t, repo)
	assert.True(t, repo.IsPrivate)

	repo, err = GetReadable(t.Context(), user4, false, "user2", "repo2")
	require.NoError(t, err)
	assert.Nil(t, repo)
	repo, err = GetReadable(t.Context(), user4, false, "user2", "no-such-repo")
	require.NoError(t, err)
	assert.Nil(t, repo)

	repo, err = GetReadable(t.Context(), user2, true, "user2", "repo2")
	require.NoError(t, err)
	assert.Nil(t, repo)
	repo, err = GetReadable(t.Context(), user2, true, "user2", "repo1")
	require.NoError(t, err)
	require.NotNil(t, repo)
	assert.Equal(t, int64(1), repo.ID)
}

func TestCreateIssue(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	repo2 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})

	before := unittest.GetCount(t, &issues_model.Issue{RepoID: repo2.ID})
	_, err := CreateIssue(t.Context(), user4, false, repo2.ID, "x", "")
	assert.ErrorIs(t, err, util.ErrNotExist)
	assert.Equal(t, before, unittest.GetCount(t, &issues_model.Issue{RepoID: repo2.ID}))

	_, err = CreateIssue(t.Context(), user2, false, 1, "  ", "")
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)

	var maxIndex int64
	_, err = db.GetEngine(t.Context()).Table("issue").Where("repo_id = ?", 1).Select("MAX(`index`)").Get(&maxIndex)
	require.NoError(t, err)
	issue, err := CreateIssue(t.Context(), user2, false, 1, "t", "b")
	require.NoError(t, err)
	assert.Equal(t, maxIndex+1, issue.Index)

	// BR-MIG-01-007: no issue while the repository is being created
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	setStatus := func(status repo_model.RepositoryStatus) {
		repo1.Status = status
		require.NoError(t, repo_model.UpdateRepositoryColsNoAutoTime(context.Background(), repo1, "status"))
	}
	setStatus(repo_model.RepositoryBeingMigrated)
	t.Cleanup(func() { setStatus(repo_model.RepositoryReady) })
	before = unittest.GetCount(t, &issues_model.Issue{RepoID: 1})
	_, err = CreateIssue(t.Context(), user2, false, 1, "t", "b")
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.EqualError(t, err, "Repository is being created, you could retry after it finished")
	assert.Equal(t, before, unittest.GetCount(t, &issues_model.Issue{RepoID: 1}))
}

// TestCreateIssueRefusesAuditor: BR-IAM-04-026 an auditor cannot create an issue through GraphQL on a repository
// readable only through the class (contract X11a section 4.4).
func TestCreateIssueRefusesAuditor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 4, true))
	defer func() { require.NoError(t, slithub_userclass_model.SetAuditorRow(ctx, 4, false)) }()

	_, err := CreateIssue(ctx, user4, false, 2, "x11a-auditor", "")
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	unittest.AssertNotExistsBean(t, &issues_model.Issue{RepoID: 2, Title: "x11a-auditor"})

	_, err = CreateIssue(ctx, user2, false, 2, "x11a-owner", "")
	require.NoError(t, err, "the owner (control)")
	_, err = CreateIssue(ctx, user4, false, 1, "x11a-public", "")
	require.NoError(t, err, "a public repository the auditor reads without the class (D3)")
}
