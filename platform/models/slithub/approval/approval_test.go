// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval

import (
	"testing"

	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func row(kind registry.ScopeKind, id int64, key string, v, locked bool) registry.Value {
	return registry.Value{ScopeKind: kind, ScopeID: id, Key: key, Value: v, Locked: locked}
}

func TestPreventAuthor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	user := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	org := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // belongs to organisation 3

	assert.True(t, PreventAuthor(t.Context(), user), "default")
	assert.True(t, PreventAuthor(t.Context(), nil), "no repository: fail closed")

	registry.Replace([]registry.Value{row(registry.ScopeRepo, 1, registry.KeyApprovalsPreventAuthor, false, false)})
	assert.False(t, PreventAuthor(t.Context(), user), "repository row false")
	assert.True(t, PreventAuthor(t.Context(), org), "another repository keeps the default")

	registry.Replace([]registry.Value{
		row(registry.ScopeOrg, 3, registry.KeyApprovalsPreventAuthor, true, true),
		row(registry.ScopeRepo, 3, registry.KeyApprovalsPreventAuthor, false, false),
	})
	assert.True(t, PreventAuthor(t.Context(), org), "the organisation lock wins over the repository row")

	broken := &repo_model.Repository{ID: 1, OwnerID: 999999}
	registry.Replace([]registry.Value{row(registry.ScopeInstance, 0, registry.KeyApprovalsPreventAuthor, false, false)})
	assert.True(t, PreventAuthor(t.Context(), broken), "an owner that cannot be loaded: fail closed")
}

func TestDismissOnPush(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	plain := &git_model.ProtectedBranch{}
	strict := &git_model.ProtectedBranch{DismissStaleApprovals: true}
	ctx := t.Context()

	assert.True(t, DismissOnPush(ctx, repo, nil), "no rule: approvals are removed by default")
	assert.True(t, DismissOnPush(ctx, nil, nil), "no repository: fail closed")
	assert.True(t, DismissOnPush(ctx, &repo_model.Repository{ID: 1, OwnerID: 999999}, nil), "no rule, scope error: fail closed")
	assert.True(t, DismissOnPush(ctx, repo, plain), "default on a protected target")
	assert.True(t, DismissOnPush(ctx, repo, strict))

	registry.Replace([]registry.Value{row(registry.ScopeRepo, 3, registry.KeyApprovalsKeepOnPush, true, false)})
	assert.False(t, DismissOnPush(ctx, repo, plain), "the project keeps approvals")
	assert.False(t, DismissOnPush(ctx, repo, nil), "the project keeps approvals without a rule")
	assert.True(t, DismissOnPush(ctx, repo, strict), "a rule that dismisses wins")

	registry.Replace([]registry.Value{row(registry.ScopeOrg, 3, registry.KeyApprovalsKeepOnPush, true, true)})
	assert.False(t, DismissOnPush(ctx, repo, plain), "locked on at the organisation")
	assert.False(t, DismissOnPush(ctx, repo, nil), "locked on, no rule")

	registry.Replace([]registry.Value{row(registry.ScopeInstance, 0, registry.KeyApprovalsKeepOnPush, true, false)})
	assert.True(t, DismissOnPush(ctx, repo, plain), "an unlocked instance value is not inherited")
	assert.True(t, DismissOnPush(ctx, &repo_model.Repository{ID: 1, OwnerID: 999999}, plain), "scope error: fail closed")
}
