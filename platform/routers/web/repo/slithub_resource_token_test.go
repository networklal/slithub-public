// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-IAM-05-003

import (
	"net/http"
	"testing"

	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRestrictedTokenWebRaw: a token restricted to user2/repo1 gets 404 on /user2/repo2/raw/... (BR-IAM-05-003 #2).
func TestRestrictedTokenWebRaw(t *testing.T) {
	unittest.PrepareTestEnv(t)
	require.NoError(t, tokenscope.SaveRestriction(t.Context(), &tokenscope.Restriction{TokenID: 3, OwnerID: 2, RepoIDs: []int64{1}}))
	u2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	request := func(repo string, credential bool) int {
		ctx, resp := contexttest.MockContext(t, "user2/"+repo+"/raw/branch/master/README.md")
		ctx.SetPathParam("username", "user2")
		ctx.SetPathParam("reponame", repo)
		ctx.Doer, ctx.IsSigned = u2, true
		if credential {
			ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:3"
		}
		context.RepoAssignment(ctx)
		return resp.Code
	}
	assert.Equal(t, http.StatusNotFound, request("repo2", true), "another private repository of the owner")
	assert.Equal(t, http.StatusOK, request("repo2", false), "the same request in a session")
	assert.Equal(t, http.StatusOK, request("repo1", true), "the repository of the restriction")
}
