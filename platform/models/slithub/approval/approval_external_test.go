// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval_test

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/approval"
	"gitea.dev/models/unittest"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRepoScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, id := range []int64{1, 3} { // a user-owned and an organisation-owned repository
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		want, err := slithub_setting.ScopeOfRepo(t.Context(), repo)
		require.NoError(t, err)
		got, err := approval.RepoScopeForTest(t.Context(), repo)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
}
