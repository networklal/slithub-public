// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package release

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-REPO-03-004: "V1" and "v1" are two tags; an exact duplicate stays refused.
func TestCreateNewTagDifferingByCase(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})

	require.NoError(t, CreateNewTag(t.Context(), user, repo, "master", "case1", ""))
	require.NoError(t, CreateNewTag(t.Context(), user, repo, "master", "Case1", ""))
	assert.True(t, IsErrTagAlreadyExists(CreateNewTag(t.Context(), user, repo, "master", "Case1", "")))

	rel, err := repo_model.GetRelease(t.Context(), repo.ID, "Case1")
	require.NoError(t, err)
	assert.Equal(t, "Case1", rel.TagName)
}
