// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package oauthapproval // slithub: BR-REPO-01-029

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVisibleInternal: a refusal names an internal repository only to who can see it.
func TestVisibleInternal(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	require.NoError(t, repo.LoadOwner(ctx))
	restricted, employee := u(t, 29), u(t, 5)
	assert.True(t, Visible(ctx, restricted, repo.Owner, repo), "public")
	require.NoError(t, slithub_repovisibility_model.SetInternal(ctx, 1, true))
	defer func() { require.NoError(t, slithub_repovisibility_model.SetInternal(ctx, 1, false)) }()
	assert.False(t, Visible(ctx, restricted, repo.Owner, repo))
	assert.True(t, Visible(ctx, employee, repo.Owner, repo))
}
