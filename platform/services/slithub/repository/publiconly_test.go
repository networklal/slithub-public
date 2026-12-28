// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReadablePublicOnlyHiddenOwner: a public-only token sees no public project of a limited organisation.
func TestReadablePublicOnlyHiddenOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	hidden := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 38})
	_, err := Readable(ctx, doer, true, hidden)
	assert.ErrorIs(t, err, util.ErrNotExist)
	_, err = Readable(ctx, doer, false, hidden)
	require.NoError(t, err)
	_, err = Readable(ctx, doer, true, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}))
	require.NoError(t, err)
}
