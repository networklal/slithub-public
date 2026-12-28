// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-ADMIN-04-031

import (
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/contexttest"
	repo_service "gitea.dev/services/repository"

	"github.com/stretchr/testify/assert"
)

func TestForkRepoToLFSLimit(t *testing.T) {
	unittest.PrepareTestEnv(t)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyLFSForkMaxObjects, Value: int64(3)}})
	t.Cleanup(func() { registry.Replace(nil) }) // A-88

	ctx, resp := contexttest.MockContext(t, "user2/lfs/fork")
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 54)
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	assert.Nil(t, ForkRepoTo(ctx, org, repo_service.ForkRepoOptions{BaseRepo: ctx.Repo.Repository, Name: "forklfs"}))
	assert.Equal(t, http.StatusBadRequest, ctx.Resp.WrittenStatus())
	assert.Contains(t, resp.Body.String(), registry.KeyLFSForkMaxObjects)
}
