// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user

import (
	"context"
	"errors"
	"testing"

	snippet_model "gitea.dev/models/slithub/snippet"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git/gitrepo"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	slithub_snippet "gitea.dev/services/slithub/snippet"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeleteUserSnippets: snippets go with their owner, and stay when the deletion rolls back (W18-COLLAB03b D13).
func TestDeleteUserSnippets(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	s, err := slithub_snippet.Create(t.Context(), u, slithub_snippet.CreateOptions{Title: "t", Content: "c"})
	require.NoError(t, err)
	dir := gitrepo.RepoLocalPath(snippet_model.StorageRepo(s.ID))

	restore := test.MockVariableValue(&deleteSnippetsByOwner, func(ctx context.Context, id int64) ([]int64, error) {
		if _, err := snippet_model.DeleteByOwner(ctx, id); err != nil {
			return nil, err
		}
		return nil, errors.New("rollback")
	})
	require.Error(t, DeleteUser(t.Context(), u, true))
	restore()
	_, err = snippet_model.GetByID(t.Context(), s.ID)
	require.NoError(t, err)
	assert.DirExists(t, dir)

	require.NoError(t, DeleteUser(t.Context(), u, true))
	_, err = snippet_model.GetByID(t.Context(), s.ID)
	assert.ErrorIs(t, err, util.ErrNotExist)
	assert.NoDirExists(t, dir)
}
