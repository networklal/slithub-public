// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository // slithub: BR-ADMIN-04-031

import (
	"testing"

	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForkLFSLimit(t *testing.T) {
	unittest.PrepareTestEnv(t)
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	base := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 54}) // 4 LFS objects
	t.Cleanup(func() { registry.Replace(nil) })                                 // A-88
	limit := func(n int64, more ...registry.Value) {
		registry.Replace(append(more, registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyLFSForkMaxObjects, Value: n}))
	}
	fork := func() (*repo_model.Repository, error) {
		return ForkRepository(t.Context(), doer, org, ForkRepoOptions{BaseRepo: base, Name: "forklfs"})
	}
	rows := func(r *repo_model.Repository) int64 {
		n, err := git_model.CountLFSMetaObjects(t.Context(), r.ID)
		require.NoError(t, err)
		return n
	}

	limit(3)
	_, err := fork()
	require.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Contains(t, err.Error(), registry.KeyLFSForkMaxObjects)
	unittest.AssertNotExistsBean(t, &repo_model.Repository{OwnerID: org.ID, LowerName: "forklfs"})
	assert.Equal(t, base.NumForks, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 54}).NumForks)

	// LFS off for the new owner copies nothing and is not limited.
	limit(3, registry.Value{ScopeKind: registry.ScopeOrg, ScopeID: org.ID, Key: registry.KeyLFSEnabled, Value: false})
	made, err := fork()
	require.NoError(t, err)
	assert.Zero(t, rows(made))
	require.NoError(t, DeleteRepositoryDirectly(t.Context(), made.ID))

	limit(4)
	made, err = fork()
	require.NoError(t, err)
	assert.EqualValues(t, 4, rows(made))
}
