// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package policy

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/structs"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: user2 owner of org3, user4 not an owner of org3, repo3 is org3/repo3 (private).
func TestPushVisibilityRefusedForNonOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	other := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	require.True(t, repo.IsPrivate)
	setPolicy := func(v string) {
		registry.Replace([]registry.Value{{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyReposVisibilityChange, Value: v}})
	}
	setPolicy(registry.ReposOwners)

	ctx, _ := contexttest.MockPrivateContext(t, "/")
	ctx.Doer = other
	assert.False(t, PushVisibility(ctx, repo, optional.Some(false)).Has())
	out := PostReceiveOutput(ctx)
	require.Len(t, out, 1)
	assert.Contains(t, out[0], "rule repos.visibility_change: only owners of org3")

	ctx, _ = contexttest.MockPrivateContext(t, "/")
	ctx.Doer = owner
	assert.Equal(t, optional.Some(false), PushVisibility(ctx, repo, optional.Some(false)))
	assert.Empty(t, PostReceiveOutput(ctx))

	ctx, _ = contexttest.MockPrivateContext(t, "/")
	ctx.Doer = other
	assert.Equal(t, optional.Some(true), PushVisibility(ctx, repo, optional.Some(true)))
	assert.Empty(t, PostReceiveOutput(ctx))

	setPolicy(registry.ReposOwnersRepoAdmins)
	ctx, _ = contexttest.MockPrivateContext(t, "/")
	ctx.Doer = other
	assert.Equal(t, optional.Some(false), PushVisibility(ctx, repo, optional.Some(false)))
	assert.Empty(t, PostReceiveOutput(ctx))
}

// TestCheckPushOption: a private organisation drops repo.private=false. // slithub: BR-REPO-01-030
func TestCheckPushOption(t *testing.T) { // slithub: BR-REPO-01-030
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	require.NoError(t, repo.LoadOwner(t.Context()))
	repo.Owner.Visibility = structs.VisibleTypePrivate
	ctx, _ := contexttest.MockPrivateContext(t, "/")
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	assert.False(t, PushVisibility(ctx, repo, optional.Some(false)).Has())
	out := PostReceiveOutput(ctx)
	require.Len(t, out, 1)
	assert.Contains(t, out[0], "rule group_ceiling")
}
