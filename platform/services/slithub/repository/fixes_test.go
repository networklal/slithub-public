// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"strings"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCreateIssueTitleMaxSize (X-09): the title cap is issues.title_max_length, default 255.
func TestCreateIssueTitleMaxSize(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	_, err := CreateIssue(t.Context(), user2, false, 1, strings.Repeat("é", 256), "")
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "title: rule max_size")
	_, err = CreateIssue(t.Context(), user2, false, 1, strings.Repeat("é", 255), "")
	require.NoError(t, err)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyIssuesTitleMaxLength, Value: int64(10)}})
	_, err = CreateIssue(t.Context(), user2, false, 1, strings.Repeat("a", 11), "")
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.ErrorContains(t, err, "title: rule max_size")
}

// TestCreateIssueBlocked (X-09): a poster blocked by the repository owner gets FORBIDDEN rule blocked.
func TestCreateIssueBlocked(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	require.NoError(t, db.Insert(t.Context(), &user_model.Blocking{BlockerID: 2, BlockeeID: user4.ID}))
	_, err := CreateIssue(t.Context(), user4, false, 1, "t", "")
	assert.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.ErrorContains(t, err, "rule blocked")
}

// TestReadablePublicOnly (X-16).
func TestReadablePublicOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	private := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	public := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.True(t, private.IsPrivate)
	require.False(t, public.IsPrivate)

	_, err := Readable(t.Context(), user2, true, private)
	assert.ErrorIs(t, err, util.ErrNotExist)
	perm, err := Readable(t.Context(), user2, false, private)
	require.NoError(t, err)
	assert.True(t, perm.IsOwner())
	_, err = Readable(t.Context(), user2, true, public)
	assert.NoError(t, err)
	_, err = Readable(t.Context(), user4, false, private)
	assert.ErrorIs(t, err, util.ErrNotExist)
}

// TestReadablePublicOnlyInternal: a public-only token does not reach an internal repository (hook 7b). // slithub: BR-REPO-01-029
func TestReadablePublicOnlyInternal(t *testing.T) { // slithub: BR-REPO-01-029
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repovisibility_model.SetInternal(t.Context(), 1, true))
	defer func() { require.NoError(t, slithub_repovisibility_model.SetInternal(t.Context(), 1, false)) }()
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	_, err := Readable(t.Context(), user4, true, repo)
	assert.ErrorIs(t, err, util.ErrNotExist)
	_, err = Readable(t.Context(), user4, false, repo)
	assert.NoError(t, err)
	_, err = Readable(t.Context(), user4, true, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4}))
	assert.NoError(t, err, "public control")
}
