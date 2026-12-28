// slithub: BR-REPO-03-040
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/git"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-REPO-03-040: delete_merged answers like the single delete on an empty repository (404, no panic) and on a pull mirror (403).
func TestDeleteMergedRefusesEmptyAndMirror(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	r := apiv1.Routes()
	tok := newToken(t, 2, auth_model.AccessTokenScopeAll)
	setFlag := func(col string, v bool) {
		_, err := db.GetEngine(context.Background()).ID(1).Cols(col).Update(&repo_model.Repository{IsEmpty: v, IsMirror: v})
		require.NoError(t, err)
	}
	t.Cleanup(func() { // later tests of the package use repo1 without a fresh database
		setFlag("is_empty", false)
		setFlag("is_mirror", false)
	})
	setFlag("is_empty", true)
	resp := call(t, r, tok, "POST", "/repos/user2/repo1/branches/delete_merged", "")
	assert.Equal(t, http.StatusNotFound, resp.Code, resp.Body.String())
	setFlag("is_empty", false)
	// a live, merged, non-default branch: only the mirror guard keeps it from being deleted
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	gitRepo, err := git.OpenRepository(t.Context(), repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	tipBefore, err := gitRepo.GetBranchCommitID(t.Context(), "develop")
	require.NoError(t, err)
	setFlag("is_mirror", true)
	resp = call(t, r, tok, "POST", "/repos/user2/repo1/branches/delete_merged", "")
	assert.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
	assert.True(t, gitRepo.IsBranchExist(t.Context(), "develop"))
	tipAfter, err := gitRepo.GetBranchCommitID(t.Context(), "develop")
	require.NoError(t, err)
	assert.Equal(t, tipBefore, tipAfter)
}
