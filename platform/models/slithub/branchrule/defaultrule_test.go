// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package branchrule

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func insertRule(t *testing.T, name string) *git_model.ProtectedBranch {
	rule := &git_model.ProtectedBranch{RepoID: 1, RuleName: name, CanPush: true}
	require.NoError(t, db.Insert(t.Context(), rule))
	return rule
}

func guarded(t *testing.T, branch string) bool {
	ok, err := GuardedBranch(t.Context(), 1, branch)
	require.NoError(t, err)
	return ok
}

func TestGuardedBranch(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("repo_id = ?", 1).Delete(new(git_model.ProtectedBranch))
	require.NoError(t, err)
	assert.False(t, guarded(t, "main"), "no rule")

	def := insertRule(t, "main")
	require.NoError(t, InsertDefault(t.Context(), 1, def.ID))
	assert.False(t, guarded(t, "main"), "untouched default")
	wild := insertRule(t, "ma*")
	assert.False(t, guarded(t, "main"), "the exact default rule wins over a wildcard over it")
	_, err = db.GetEngine(t.Context()).ID(wild.ID).Delete(new(git_model.ProtectedBranch))
	require.NoError(t, err)
	require.NoError(t, DeleteDefaultByRule(t.Context(), def.ID))
	assert.True(t, guarded(t, "main"), "adopted default")

	insertRule(t, "release/*")
	assert.True(t, guarded(t, "release/1"), "user wildcard rule")
	assert.False(t, guarded(t, "feature"))
}

func TestIsDefault(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	def := insertRule(t, "main-x")
	other := insertRule(t, "other-x")
	require.NoError(t, InsertDefault(t.Context(), 1, def.ID))
	for name, c := range map[string]struct {
		rule *git_model.ProtectedBranch
		want bool
	}{
		"marker rule":        {def, true},
		"other rule":         {other, false},
		"nil":                {nil, false},
		"another repository": {&git_model.ProtectedBranch{ID: def.ID, RepoID: 2}, false},
	} {
		got, err := IsDefault(t.Context(), c.rule)
		require.NoError(t, err)
		assert.Equal(t, c.want, got, name)
	}
	require.NoError(t, DeleteByRepo(t.Context(), 1))
	got, err := IsDefault(t.Context(), def)
	require.NoError(t, err)
	assert.False(t, got)
}
