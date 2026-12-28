// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cargo // slithub: BR-REPO-01-029

import (
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// TestIndexRepositoryPrivateOrg: the index of a private organisation is private, as the group ceiling demands.
func TestIndexRepositoryPrivateOrg(t *testing.T) {
	unittest.PrepareTestEnv(t)
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	org.Visibility = structs.VisibleTypePrivate
	require.NoError(t, user_model.UpdateUserCols(t.Context(), org, "visibility"))
	repo, err := getOrCreateIndexRepository(t.Context(), unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2}), org)
	require.NoError(t, err)
	assert.True(t, repo.IsPrivate)
}
