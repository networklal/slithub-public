// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository // slithub: BR-MIG-04-001

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlaceholderNeverOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	ph := &user_model.User{Name: "x-placeholder", Email: "x-placeholder@example.com", Type: user_model.UserTypeRemoteUser}
	require.NoError(t, user_model.AdminCreateUser(ctx, ph, &user_model.Meta{}))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})

	_, err := CreateRepositoryDirectly(ctx, admin, ph, CreateRepoOptions{Name: "never"}, true)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = GenerateRepository(ctx, admin, ph, repo, GenerateRepoOptions{Name: "never2", GitContent: true})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	err = StartRepositoryTransfer(ctx, admin, ph, repo, nil)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule placeholder_no_access")

	unittest.AssertNotExistsBean(t, &repo_model.Repository{OwnerID: ph.ID})
	unittest.AssertNotExistsBean(t, &repo_model.Collaboration{UserID: ph.ID})
	unittest.AssertCount(t, &repo_model.RepoTransfer{RecipientID: ph.ID}, 0)
}
