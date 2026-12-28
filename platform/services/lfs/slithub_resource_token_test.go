// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package lfs // slithub: BR-IAM-05-003

import (
	"net/http"
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRestrictedTokenLFS: a token restricted to user2/repo1 gets 401, as for a missing repository, on the LFS batch of user2/repo2 (BR-IAM-05-003 #2).
func TestRestrictedTokenLFS(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: 3, OwnerID: 2, RepoIDs: []int64{1}}))

	ctx, resp := contexttest.MockContext(t, "user2/repo2.git/info/lfs/objects/batch")
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	ctx.IsSigned = true
	ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:3"
	assert.Nil(t, getAuthenticatedRepository(ctx, &requestContext{User: "user2", Repo: "repo2"}, false))
	assert.Equal(t, http.StatusUnauthorized, resp.Code) // slithub: BR-ADMIN-08-010
	repo2 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	assert.False(t, authenticate(ctx, repo2, "", true, false), "the lock endpoints refuse it too")

	ctx, resp = contexttest.MockContext(t, "user2/repo1.git/info/lfs/objects/batch")
	ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	ctx.IsSigned = true
	ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:3"
	assert.NotNil(t, getAuthenticatedRepository(ctx, &requestContext{User: "user2", Repo: "repo1"}, false))
	assert.Equal(t, http.StatusOK, resp.Code)
}
